package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/metrics"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/sshd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/sshtransport"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/web"
	"github.com/jlrickert/airlock/internal/wire"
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
	// SSHReady, if set, receives the SSH endpoint's bound address.
	SSHReady func(addr string)
	// MetricsReady, if set, receives the metrics listener's bound address.
	MetricsReady func(addr string)
	// Transport reaches servers; nil is SSH. FetchHostKey reads a
	// server's host key for pinning; nil reads it over SSH.
	Transport    transport.Transport
	FetchHostKey func(ctx context.Context, host string, port int) (ssh.PublicKey, error)
}

func newLogger(w io.Writer, level string) *slog.Logger {
	var l slog.Level
	_ = l.UnmarshalText([]byte(level))
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: l}))
}

// Serve runs airlockd until ctx is done.
func Serve(ctx context.Context, cfg *Config, opts Options) error {
	d, err := build(cfg, opts)
	if err != nil {
		return err
	}
	defer d.close()
	return d.run(ctx)
}

// airlockd is the gateway built from its configuration: the state file
// and vault open, every part wired, nothing listening yet.
type airlockd struct {
	cfg     *Config
	opts    Options
	log     *slog.Logger
	started time.Time

	auditF           *auditFile
	certs            []*certFiles
	apiCert, webCert *certFiles
	ring             *audit.Ring
	met              *metrics.Metrics

	st         *store.Store
	vs         *vault.State
	devices    *approval.Devices
	changes    *approval.Queue
	authority  *access.Authority
	sessions   *live.Registry
	recordings *recording.Store
	tunnels    *tunnel.Service
	shells     *shell.Service
	databases  *database.Service
	gw         *gateway.Gateway
	own        *owner.Service
	// api serves /api/v1 and /mcp, and tunnels, and shells too; ssh and gui are nil
	// when the SSH endpoint or the web GUI is off.
	api http.Handler
	ssh *sshd.Server
	gui *web.Server

	// closers run in reverse when airlockd stops.
	closers []func()
}

// build opens the state and wires airlockd's parts.
func build(cfg *Config, opts Options) (d *airlockd, err error) {
	if opts.Stderr == nil {
		opts.Stderr = os.Stderr
	}
	d = &airlockd{cfg: cfg, opts: opts, log: newLogger(opts.Stderr, cfg.LogLevel), started: time.Now()}
	defer func() {
		if err != nil {
			d.close()
		}
	}()
	log := d.log
	if err := hardenProcess(); err != nil {
		log.Warn("could not harden process", "err", err)
	}

	auditOut := opts.Stderr
	if cfg.AuditLog != "" {
		f, err := openAuditFile(cfg.AuditLog)
		if err != nil {
			return d, fmt.Errorf("audit log: %w", err)
		}
		d.onClose(func() { _ = f.Close() })
		auditOut, d.auditF = f, f
	}
	// TLS pairs load before anything listens, so an unreadable key stops
	// airlockd with a clear error instead of after it reported listening.
	if cfg.API.TLS != nil {
		c, err := loadCert(cfg.API.TLS)
		if err != nil {
			return d, err
		}
		d.apiCert, d.certs = c, append(d.certs, c)
	}
	if cfg.Web != nil && cfg.Web.TLS != nil {
		c, err := loadCert(cfg.Web.TLS)
		if err != nil {
			return d, fmt.Errorf("web: %w", err)
		}
		d.webCert, d.certs = c, append(d.certs, c)
	}
	// The ring keeps recent records for airlock audit tail; metrics count
	// tool calls, tunnels and logins from the same records.
	d.ring = audit.NewRing(2000)
	var auditH slog.Handler = slog.NewJSONHandler(auditOut, nil)
	if cfg.Metrics != nil {
		d.met = metrics.New(opts.Version)
		auditH = d.met.Handler(auditH)
	}
	auditH = d.ring.Handler(auditH).WithAttrs([]slog.Attr{slog.String("log", "audit")})
	events := audit.NewLog(auditH)

	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return d, err
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return d, err
	}
	d.st = st
	d.onClose(func() { _ = st.Close() })

	vs := &vault.State{}
	d.vs = vs
	d.onClose(func() { vs.Set(nil) })
	h, err := st.VaultHeader()
	if err != nil {
		return d, err
	}
	if h == nil {
		return d, errors.New("the vault is not initialized; run airlockd init")
	}
	secret, source, err := vault.LoadSecret()
	switch {
	case errors.Is(err, vault.ErrNoSecret):
		log.Warn("no vault secret configured; starting sealed (unlock with airlock vault unlock)")
	case err != nil:
		return d, err
	default:
		k, err := vault.Unlock(h, secret)
		secret.Wipe()
		if err != nil {
			return d, fmt.Errorf("vault secret from %s: %w", source, err)
		}
		vs.Set(k)
		log.Info("vault unlocked", "source", source)
	}

	tr := opts.Transport
	if tr == nil {
		sshT := sshtransport.New(sshtransport.Config{
			Store: st, Vault: vs, BreakerFor: cfg.Breaker(), Log: log,
			DialTimeout: time.Duration(cfg.Servers.DialTimeout), IdleTimeout: time.Duration(cfg.Servers.IdleTimeout),
			TunnelLanes: cfg.TunnelLanes(),
		})
		d.onClose(sshT.Close)
		tr = sshT
	}
	fetchHostKey := opts.FetchHostKey
	if fetchHostKey == nil {
		dialTimeout := time.Duration(cfg.Servers.DialTimeout)
		if dialTimeout == 0 {
			dialTimeout = 10 * time.Second
		}
		fetchHostKey = func(ctx context.Context, host string, port int) (ssh.PublicKey, error) {
			return sshtransport.FetchHostKey(ctx, host, port, dialTimeout)
		}
	}
	// Pending CLI logins, approved in the GUI (without a GUI there is none),
	// and CLI changes held for the owner's passkey.
	d.devices, d.changes = &approval.Devices{}, &approval.Queue{}
	// Who may open what, and what is open. Hijacked connections and SSH
	// channels outlive http.Server.Shutdown, so closing the registry ends
	// them and waits for their close records.
	d.authority = access.New(st, events)
	// Jobs on databases let go of what they hold before their service does.
	d.onClose(func() {
		if d.databases != nil {
			d.databases.Close()
		}
	})
	d.sessions = live.New(live.Config{Store: st, Grants: d.authority.Grants})
	d.onClose(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = d.sessions.Close(cctx)
	})
	d.tunnels = tunnel.New(tunnel.Config{Store: st, Transport: tr, Access: d.authority, Live: d.sessions, Audit: events, Log: log,
		Limits: live.Limits{
			PerConnection: cfg.Tunnels.PerConnection,
			IdleTimeout:   time.Duration(cfg.Tunnels.IdleTimeout),
			MaxDuration:   time.Duration(cfg.Tunnels.MaxDuration),
		}})
	d.recordings = &recording.Store{Dir: cfg.RecordingsPath(), Max: int64(cfg.Recordings.MaxSize),
		Retention: time.Duration(cfg.Recordings.Retention)}
	d.shells = shell.New(shell.Config{Store: st, Transport: tr, Recordings: d.recordings, Access: d.authority, Live: d.sessions,
		Audit: events, Log: log, Limits: live.Limits{
			PerConnection: cfg.Shells.PerConnection,
			IdleTimeout:   time.Duration(cfg.Shells.IdleTimeout),
			MaxDuration:   time.Duration(cfg.Shells.MaxDuration),
		}})
	if d.databases, err = database.New(database.Config{Store: st, Vault: vs, Transport: tr, Access: d.authority, Audit: events,
		Live: d.sessions, Log: log, Programs: database.Programs{Paths: cfg.Databases.Programs},
		BackupsDir: cfg.BackupsPath(), BackupsMax: int64(cfg.Databases.MaxBackups),
		MaxJobs: cfg.Databases.MaxJobs, JobTime: time.Duration(cfg.Databases.MaxDuration)}); err != nil {
		return d, fmt.Errorf("databases: %w", err)
	}
	d.gw = gateway.New(gateway.Config{
		Store: st, Transport: tr, Access: d.authority, Log: log, Audit: events, Version: opts.Version,
		PerConnection: cfg.Tools.PerConnection, Total: cfg.Tools.Total,
		SessionTimeout: time.Duration(cfg.API.SessionTimeout),
		BehindProxy:    len(cfg.API.TrustedProxies) > 0,
		Databases:      d.databases,
		Shells:         d.shells, CommandOutput: int(cfg.Shells.MaxOutput),
		Outputs: gateway.OutputsConfig{TTL: time.Duration(cfg.Outputs.TTL), MaxSize: int(cfg.Outputs.MaxSize),
			MaxMemory: int(cfg.Outputs.MaxMemory)},
	})
	d.onClose(d.gw.Close)
	d.own = &owner.Service{Store: st, Vault: vs, Transport: tr, FetchHostKey: fetchHostKey, Access: d.authority, Live: d.sessions,
		Tunnels: d.tunnels, Shells: d.shells, Databases: d.databases, Recordings: d.recordings, Audit: events}

	// The SSH endpoint: forwarding-only, for people with registered keys.
	if e := cfg.SSHEndpoint; e != nil {
		signer, err := sshd.HostKey(cfg.SSHHostKeyPath())
		if err != nil {
			return d, fmt.Errorf("ssh endpoint host key: %w", err)
		}
		d.ssh = sshd.New(sshd.Config{Store: st, Access: d.authority, Live: d.sessions, Tunnels: d.tunnels, Shells: d.shells, HostKey: signer,
			AllowedCIDRs: prefixes(e.AllowedCIDRs), Log: log, Audit: events, CertsOnly: !e.KeysAccepted()})
		d.own.SSHEndpoint = &wire.SSHEndpointInfo{Listen: e.Listen, Fingerprint: d.ssh.Fingerprint(), CertsOnly: !e.KeysAccepted()}
		d.own.SSHCertMaxTTL = time.Duration(e.MaxCertTTL)
	}

	apiSrv := &api.Server{Owner: d.own, Tools: d.gw, Records: d.ring, Log: log, Devices: d.devices, Approvals: d.changes}
	if cfg.Web != nil {
		apiSrv.WebURL = strings.TrimRight(cfg.Web.BaseURL, "/")
	}
	mux := http.NewServeMux()
	mux.Handle(wire.Prefix+"/", apiSrv.Handler())
	mux.Handle("/mcp", d.gw.Handler())
	mux.Handle(wire.TunnelPath, d.tunnels.Handler())
	mux.Handle(wire.ShellPath, d.shells.Handler())
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})
	d.api = wire.BehindProxies(prefixes(cfg.API.TrustedProxies), mux)

	if cfg.Web != nil {
		if d.gui, err = web.New(web.Config{
			Owner: d.own, Log: log, BaseURL: cfg.Web.BaseURL,
			PublicURL:    strings.TrimRight(cfg.API.PublicURL, "/"),
			AllowedCIDRs: prefixes(cfg.Web.AllowedCIDRs), TrustedProxies: prefixes(cfg.Web.TrustedProxies),
			Version: opts.Version, Tools: d.gw, Records: d.ring, Devices: d.devices, Approvals: d.changes,
		}); err != nil {
			return d, fmt.Errorf("web: %w", err)
		}
	}
	if d.met != nil {
		addMetricGauges(d.met, st, vs, d.sessions, d.changes)
	}
	return d, nil
}

func (d *airlockd) onClose(f func()) { d.closers = append(d.closers, f) }

// close releases what build opened, last first.
func (d *airlockd) close() {
	for i := len(d.closers) - 1; i >= 0; i-- {
		d.closers[i]()
	}
	d.closers = nil
}

// listeners is what run listens on; each is nil when its part is off.
type listeners struct {
	api, admin, ssh, web, metrics net.Listener
}

func (l *listeners) close() {
	for _, ln := range []net.Listener{l.api, l.admin, l.ssh, l.web, l.metrics} {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

// listen binds every listener, or none.
func (d *airlockd) listen(ctx context.Context) (*listeners, error) {
	cfg := d.cfg
	var l listeners
	var lc net.ListenConfig
	fail := func(what string, err error) (*listeners, error) {
		l.close()
		if what != "" {
			err = fmt.Errorf("%s: %w", what, err)
		}
		return nil, err
	}
	var err error
	if d.ssh != nil {
		if l.ssh, err = lc.Listen(ctx, "tcp", cfg.SSHEndpoint.Listen); err != nil {
			return fail("ssh endpoint", err)
		}
	}
	if l.api, err = lc.Listen(ctx, "tcp", cfg.API.Listen); err != nil {
		return fail("", err)
	}
	if l.admin, err = listenAdmin(cfg.SocketPath()); err != nil {
		return fail("", err)
	}
	if d.gui != nil {
		if l.web, err = lc.Listen(ctx, "tcp", cfg.Web.Listen); err != nil {
			return fail("web", err)
		}
	}
	if m := cfg.Metrics; m != nil {
		if l.metrics, err = lc.Listen(ctx, "tcp", m.Listen); err != nil {
			return fail("metrics", err)
		}
	}
	return &l, nil
}

// run listens and serves until ctx is done or a server fails, then
// shuts the servers down.
func (d *airlockd) run(ctx context.Context) error {
	cfg, opts, log := d.cfg, d.opts, d.log
	// SIGHUP reopens the audit log, after logrotate moved it aside, and
	// reloads the TLS certificates, after a renewal.
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				d.reload()
			}
		}
	}()
	go sweepRecordings(ctx, d.recordings, log)

	l, err := d.listen(ctx)
	if err != nil {
		return err
	}
	httpServer := func(h http.Handler, readTimeout time.Duration, maxHeader int) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       readTimeout,
			IdleTimeout:       2 * time.Minute,
			MaxHeaderBytes:    maxHeader,
			ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
	}
	srv := httpServer(d.api, 0, 64<<10)
	if d.apiCert != nil {
		srv.TLSConfig = d.apiCert.tlsConfig()
	}
	info := &daemonInfo{version: opts.Version, started: d.started, live: d.sessions, grants: d.authority.Grants, approvals: d.changes,
		listeners: []Listener{{Name: "api", Addr: l.api.Addr().String(), Detail: map[bool]string{true: "tls", false: "plain http"}[cfg.API.TLS != nil]}}}
	if d.ssh != nil {
		info.listeners = append(info.listeners, Listener{Name: "ssh endpoint", Addr: l.ssh.Addr().String(), Detail: "host key " + d.ssh.Fingerprint()})
	}
	admSrv := &http.Server{Handler: adminHandler(admin{st: d.st, vs: d.vs, own: d.own, log: log, info: info}), ReadHeaderTimeout: 10 * time.Second}
	var webSrv, metSrv *http.Server
	if d.gui != nil {
		webSrv = httpServer(d.gui.Handler(), 30*time.Second, 64<<10)
		if d.webCert != nil {
			webSrv.TLSConfig = d.webCert.tlsConfig()
		}
	}
	if l.metrics != nil {
		metSrv = httpServer(d.met.HTTPHandler(prefixes(cfg.Metrics.AllowedCIDRs)), 30*time.Second, 16<<10)
		metSrv.WriteTimeout, metSrv.IdleTimeout = 30*time.Second, 0
		info.listeners = append(info.listeners, Listener{Name: "metrics", Addr: l.metrics.Addr().String()})
	}
	if l.web != nil {
		info.listeners = append(info.listeners, Listener{Name: "web", Addr: l.web.Addr().String(), Detail: cfg.Web.BaseURL})
	}

	// One slot per server that can fail, so none blocks after the first.
	errc := make(chan error, 5)
	serve := func(s *http.Server, ln net.Listener, tls bool) {
		if tls {
			errc <- s.ServeTLS(ln, "", "")
		} else {
			errc <- s.Serve(ln)
		}
	}
	go serve(srv, l.api, cfg.API.TLS != nil)
	go serve(admSrv, l.admin, false)
	if d.ssh != nil {
		go func() {
			if err := d.ssh.Serve(l.ssh); err != nil {
				errc <- fmt.Errorf("ssh endpoint: %w", err)
			}
		}()
		log.Info("ssh endpoint listening", "addr", l.ssh.Addr().String(), "fingerprint", d.ssh.Fingerprint())
		if opts.SSHReady != nil {
			opts.SSHReady(l.ssh.Addr().String())
		}
	}
	log.Info("airlockd listening", "addr", l.api.Addr().String(), "tls", cfg.API.TLS != nil, "version", opts.Version)
	if opts.Ready != nil {
		opts.Ready(l.api.Addr().String())
	}
	if webSrv != nil {
		go serve(webSrv, l.web, cfg.Web.TLS != nil)
		log.Info("web GUI listening", "addr", l.web.Addr().String(), "base_url", cfg.Web.BaseURL, "tls", cfg.Web.TLS != nil)
		if opts.WebReady != nil {
			opts.WebReady(l.web.Addr().String())
		}
	}
	if metSrv != nil {
		go serve(metSrv, l.metrics, false)
		log.Info("metrics listening", "addr", l.metrics.Addr().String())
		if opts.MetricsReady != nil {
			opts.MetricsReady(l.metrics.Addr().String())
		}
	}
	notifySystemd("READY=1")

	select {
	case <-ctx.Done():
	case err = <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
	}
	notifySystemd("STOPPING=1")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = d.sessions.Close(sctx)
	_ = d.changes.Close(sctx)
	if d.ssh != nil {
		_ = l.ssh.Close()
		d.ssh.Close()
	}
	for _, s := range []*http.Server{srv, admSrv, webSrv, metSrv} {
		if s != nil {
			_ = s.Shutdown(sctx)
		}
	}
	_ = os.Remove(cfg.SocketPath())
	log.Info("airlockd stopped")
	return err
}

// reload reopens the audit log and reloads the TLS certificates.
func (d *airlockd) reload() {
	log := d.log
	if d.auditF == nil {
		log.Info("SIGHUP: the audit log goes to stderr; nothing to reopen")
	} else if err := d.auditF.Reopen(); err != nil {
		log.Error("SIGHUP: could not reopen the audit log", "path", d.cfg.AuditLog, "err", err)
	} else {
		log.Info("SIGHUP: audit log reopened", "path", d.cfg.AuditLog)
	}
	for _, c := range d.certs {
		if err := c.reload(); err != nil {
			log.Error("SIGHUP: could not reload a certificate; the old one stays in use", "err", err)
		} else {
			log.Info("SIGHUP: certificate reloaded", "cert", c.cert)
		}
	}
}

// sweepRecordings deletes old shell recordings at start and then daily.
func sweepRecordings(ctx context.Context, rs *recording.Store, log *slog.Logger) {
	t := time.NewTicker(24 * time.Hour)
	defer t.Stop()
	for {
		if n, err := rs.Sweep(); err != nil {
			log.Error("shell recordings: sweep", "err", err)
		} else if n > 0 {
			log.Info("shell recordings: deleted old recordings", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// addMetricGauges adds the gauges read on each scrape.
func addMetricGauges(m *metrics.Metrics, st *store.Store, vs *vault.State, sessions *live.Registry, changes *approval.Queue) {
	one := func(v float64) []metrics.Sample { return []metrics.Sample{{Value: v}} }
	b2f := map[bool]float64{true: 1, false: 0}
	m.AddGauge(metrics.Gauge{Name: "airlock_vault_sealed", Help: "1 while the vault is sealed and no tool can run.",
		Read: func() []metrics.Sample { return one(b2f[vs.Sealed()]) }})
	m.AddGauge(metrics.Gauge{Name: "airlock_connections", Help: "Connections configured.",
		Read: func() []metrics.Sample {
			conns, _ := st.ListConnections()
			return one(float64(len(conns)))
		}})
	m.AddGauge(metrics.Gauge{Name: "airlock_connection_blocked", Help: "1 for each connection blocked after a rejected login.",
		Read: func() []metrics.Sample {
			var out []metrics.Sample
			breakers, _ := st.ListBreakers()
			now := time.Now()
			for _, b := range breakers {
				if b.Open(now) {
					out = append(out, metrics.Sample{Labels: []string{"connection", b.Connection}, Value: 1})
				}
			}
			return out
		}})
	m.AddGauge(metrics.Gauge{Name: "airlock_tunnels_open", Help: "Open tunnels by connection.",
		Read: func() []metrics.Sample {
			var out []metrics.Sample
			for c, n := range sessions.Active(live.Tunnel) {
				out = append(out, metrics.Sample{Labels: []string{"connection", c}, Value: float64(n)})
			}
			return out
		}})
	m.AddGauge(metrics.Gauge{Name: "airlock_shells_open", Help: "Open shell sessions and commands by connection.",
		Read: func() []metrics.Sample {
			var out []metrics.Sample
			for c, n := range sessions.Active(live.Shell) {
				out = append(out, metrics.Sample{Labels: []string{"connection", c}, Value: float64(n)})
			}
			return out
		}})
	m.AddGauge(metrics.Gauge{Name: "airlock_approvals_pending", Help: "CLI changes waiting for the owner's passkey.",
		Read: func() []metrics.Sample { return one(float64(len(changes.Pending()))) }})
	m.AddGauge(metrics.Gauge{Name: "airlock_web_sessions", Help: "Signed-in web GUI sessions.",
		Read: func() []metrics.Sample {
			ss, _ := st.ListWebSessions()
			return one(float64(liveSessions(ss, time.Now())))
		}})
}
