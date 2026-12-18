package daemon

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/sshtransport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/web"
)

// Options are runtime inputs to Serve besides the config file.
type Options struct {
	Version string
	// Stderr receives operational logs (default os.Stderr).
	Stderr io.Writer
	// Ready, if set, receives the bound address once listening.
	Ready func(addr string)
	// WebReady, if set, receives the GUI's bound address once listening.
	WebReady func(addr string)
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

// Serve runs airlockd until ctx is done.
func Serve(ctx context.Context, cfg *Config, opts Options) error {
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	log := newLogger(opts.Stderr, cfg.LogLevel)
	if err := hardenProcess(); err != nil {
		log.Warn("could not harden process", "err", err)
	}

	auditOut := opts.Stderr
	if cfg.AuditLog != "" {
		f, err := os.OpenFile(cfg.AuditLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600) // #nosec G304 -- operator config
		if err != nil {
			return fmt.Errorf("audit log: %w", err)
		}
		defer f.Close()
		auditOut = f
	}
	// The ring keeps recent records for airlock audit tail.
	ring := audit.NewRing(2000)
	auditLog := slog.New(ring.Handler(slog.NewJSONHandler(auditOut, nil))).With("log", "audit")

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	vs := &vault.State{}
	h, err := st.VaultHeader()
	if err != nil {
		return err
	}
	if h == nil {
		return errors.New("the vault is not initialized; run airlockd init")
	}
	secret, source, err := vault.LoadSecret()
	switch {
	case errors.Is(err, vault.ErrNoSecret):
		log.Warn("no vault secret configured; starting sealed (unlock with airlock vault unlock)")
	case err != nil:
		return err
	default:
		k, err := vault.Unlock(h, secret)
		secret.Wipe()
		if err != nil {
			return fmt.Errorf("vault secret from %s: %w", source, err)
		}
		vs.Set(k)
		log.Info("vault unlocked", "source", source)
	}
	defer vs.Set(nil)

	tr := sshtransport.New(sshtransport.Config{
		Store: st, Vault: vs, BreakerFor: cfg.Breaker(), Log: log,
		DialTimeout: time.Duration(cfg.SSH.DialTimeout), IdleTimeout: time.Duration(cfg.SSH.IdleTimeout),
	})
	defer tr.Close()
	gw := gateway.New(gateway.Config{
		Store: st, Transport: tr, Log: log, Audit: auditLog, Version: opts.Version,
		PerConnection: cfg.Limits.PerConnection, Total: cfg.Limits.Total,
		SessionTimeout: time.Duration(cfg.SessionTimeout),
	})
	defer gw.Close()
	dialTimeout := time.Duration(cfg.SSH.DialTimeout)
	if dialTimeout == 0 {
		dialTimeout = 10 * time.Second
	}
	apiSrv := &api.Server{Store: st, Vault: vs, Transport: tr, Tools: gw, Audit: ring, Log: log,
		FetchHostKey: func(ctx context.Context, host string, port int) (ssh.PublicKey, error) {
			return sshtransport.FetchHostKey(ctx, host, port, dialTimeout)
		}}

	mux := http.NewServeMux()
	mux.Handle(api.Prefix+"/", apiSrv.Handler())
	mux.Handle("/mcp", gw.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})

	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	if cfg.TLS != nil {
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
	}

	adm, err := listenAdmin(cfg.SocketPath())
	if err != nil {
		_ = ln.Close()
		return err
	}
	admSrv := &http.Server{Handler: adminHandler(st, vs, log), ReadHeaderTimeout: 10 * time.Second}

	var webSrv *http.Server
	var webLn net.Listener
	if cfg.Web != nil {
		gui, err := web.New(web.Config{
			Store: st, Vault: vs, Log: log, Audit: auditLog, BaseURL: cfg.Web.BaseURL,
			AllowedCIDRs: prefixes(cfg.Web.AllowedCIDRs), TrustedProxies: prefixes(cfg.Web.TrustedProxies),
			Version: opts.Version,
		})
		if err == nil {
			webLn, err = (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Web.Listen)
		}
		if err != nil {
			_ = ln.Close()
			_ = adm.Close()
			return fmt.Errorf("web: %w", err)
		}
		webSrv = &http.Server{
			Handler:           gui.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    64 << 10,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
		if cfg.Web.TLS != nil {
			webSrv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13}
		}
	}

	errc := make(chan error, 3)
	go func() {
		if cfg.TLS != nil {
			errc <- srv.ServeTLS(ln, cfg.TLS.Cert, cfg.TLS.Key)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	go func() { errc <- admSrv.Serve(adm) }()
	log.Info("airlockd listening", "addr", ln.Addr().String(), "tls", cfg.TLS != nil, "version", opts.Version)
	if opts.Ready != nil {
		opts.Ready(ln.Addr().String())
	}
	if webSrv != nil {
		go func() {
			if cfg.Web.TLS != nil {
				errc <- webSrv.ServeTLS(webLn, cfg.Web.TLS.Cert, cfg.Web.TLS.Key)
			} else {
				errc <- webSrv.Serve(webLn)
			}
		}()
		log.Info("web GUI listening", "addr", webLn.Addr().String(), "base_url", cfg.Web.BaseURL, "tls", cfg.Web.TLS != nil)
		if opts.WebReady != nil {
			opts.WebReady(webLn.Addr().String())
		}
	}

	select {
	case <-ctx.Done():
	case err = <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(sctx)
	_ = admSrv.Shutdown(sctx)
	if webSrv != nil {
		_ = webSrv.Shutdown(sctx)
	}
	_ = os.Remove(cfg.SocketPath())
	log.Info("airlockd stopped")
	return err
}
