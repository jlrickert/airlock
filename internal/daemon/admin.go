package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

// The admin socket lets airlockd's own commands reach a running daemon,
// which holds the state file's lock. Access is controlled by file
// permissions: the socket is 0600 in the 0700 state folder.

// listenAdmin opens the admin socket, replacing a stale one.
func listenAdmin(path string) (net.Listener, error) {
	if c, err := dialUnix(path); err == nil {
		_ = c.Close()
		return nil, fmt.Errorf("another airlockd is running (%s answers)", path)
	}
	_ = os.Remove(path)
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// OwnerTokenRequest asks for a new owner token.
type OwnerTokenRequest struct {
	Name    string `json:"name"`
	Expires string `json:"expires,omitempty"` // e.g. 30d; "0" means never
}

// OwnerTokenResponse carries the token secret, shown once.
type OwnerTokenResponse struct {
	Name    string    `json:"name"`
	Secret  string    `json:"secret"`
	Expires time.Time `json:"expires,omitzero"`
}

// SecretRequest carries a vault secret.
type SecretRequest struct {
	Secret string `json:"secret"`
}

// AdminStatus reports the vault state.
type AdminStatus struct {
	Sealed bool   `json:"sealed"`
	KDF    string `json:"kdf"`
}

type admin struct {
	st  *store.Store
	vs  *vault.State
	log *slog.Logger
}

func (a admin) ownerToken(req OwnerTokenRequest) (OwnerTokenResponse, error) {
	if req.Name == "" {
		req.Name = "owner-" + time.Now().UTC().Format("20060102-150405")
	}
	tok := store.Token{Name: req.Name, Kind: store.TokenOwner}
	if req.Expires != "" && req.Expires != "0" {
		d, err := ParseTTL(req.Expires)
		if err != nil {
			return OwnerTokenResponse{}, err
		}
		if d > 0 {
			tok.Expires = time.Now().UTC().Add(d)
		}
	}
	t, secret, err := a.st.CreateToken(tok)
	if err != nil {
		return OwnerTokenResponse{}, err
	}
	a.log.Info("owner token created", "name", t.Name, "expires", t.Expires)
	return OwnerTokenResponse{Name: t.Name, Secret: secret, Expires: t.Expires}, nil
}

func (a admin) rekey(newSecret string) (AdminStatus, error) {
	k, err := a.vs.Keyring()
	if err != nil {
		return AdminStatus{}, err
	}
	s := vault.ParseSecret([]byte(newSecret))
	defer s.Wipe()
	h, err := k.Rekey(s)
	if err != nil {
		return AdminStatus{}, err
	}
	if err := a.st.RekeyVault(h); err != nil {
		return AdminStatus{}, err
	}
	a.log.Info("vault rekeyed", "kdf", h.KDF)
	return AdminStatus{Sealed: false, KDF: h.KDF}, nil
}

func (a admin) unlock(secret string) (AdminStatus, error) {
	h, err := a.st.VaultHeader()
	if err != nil {
		return AdminStatus{}, err
	}
	if h == nil {
		return AdminStatus{}, errors.New("the vault is not initialized")
	}
	s := vault.ParseSecret([]byte(secret))
	defer s.Wipe()
	k, err := vault.Unlock(h, s)
	if err != nil {
		return AdminStatus{}, err
	}
	a.vs.Set(k)
	a.log.Info("vault unlocked", "source", "admin socket")
	return AdminStatus{KDF: h.KDF}, nil
}

// PasswordRequest sets the owner's web password.
type PasswordRequest struct {
	Password string `json:"password"`
}

// setPassword sets the owner's password. TOTP is sealed under the old
// password, which this break-glass path does not know, so it is turned
// off; existing web sessions end.
func (a admin) setPassword(pw string) error {
	if err := passwd.Check(pw); err != nil {
		return err
	}
	h, err := passwd.Hash(pw, passwd.Default)
	if err != nil {
		return err
	}
	_, err = a.st.UpdateOwner(func(o *store.Owner) error {
		o.PasswordHash, o.TOTP, o.TOTPLastStep = h, nil, 0
		return nil
	})
	if err != nil {
		return err
	}
	if err := a.st.DeleteWebSessions(""); err != nil {
		return err
	}
	a.log.Info("owner password set; TOTP off, web sessions ended")
	return nil
}

func (a admin) resetFactors() error {
	if err := a.st.ResetFactors(); err != nil {
		return err
	}
	a.log.Info("owner factors reset: passkeys and TOTP removed, password login on, web sessions ended")
	return nil
}

func (a admin) status() (AdminStatus, error) {
	h, err := a.st.VaultHeader()
	if err != nil || h == nil {
		return AdminStatus{Sealed: true}, err
	}
	return AdminStatus{Sealed: a.vs.Sealed(), KDF: h.KDF}, nil
}

func adminHandler(st *store.Store, vs *vault.State, log *slog.Logger) http.Handler {
	a := admin{st: st, vs: vs, log: log}
	mux := http.NewServeMux()
	reply := func(w http.ResponseWriter, v any, err error) {
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(v)
	}
	decode := func(r *http.Request, v any) error {
		dec := json.NewDecoder(io.LimitReader(r.Body, 1<<16))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		s, err := a.status()
		reply(w, s, err)
	})
	mux.HandleFunc("POST /owner-token", func(w http.ResponseWriter, r *http.Request) {
		var req OwnerTokenRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := a.ownerToken(req)
		reply(w, res, err)
	})
	mux.HandleFunc("POST /owner/password", func(w http.ResponseWriter, r *http.Request) {
		var req PasswordRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		reply(w, struct{}{}, a.setPassword(req.Password))
	})
	mux.HandleFunc("POST /owner/reset-factors", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, struct{}{}, a.resetFactors())
	})
	mux.HandleFunc("POST /vault/rekey", func(w http.ResponseWriter, r *http.Request) {
		var req SecretRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := a.rekey(req.Secret)
		reply(w, res, err)
	})
	mux.HandleFunc("POST /vault/unlock", func(w http.ResponseWriter, r *http.Request) {
		var req SecretRequest
		if err := decode(r, &req); err != nil {
			reply(w, nil, err)
			return
		}
		res, err := a.unlock(req.Secret)
		reply(w, res, err)
	})
	return mux
}

func dialUnix(path string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return (&net.Dialer{}).DialContext(ctx, "unix", path)
}

// ErrNotRunning means no daemon answers on the admin socket.
var ErrNotRunning = errors.New("airlockd is not running")

// AdminClient talks to a running daemon over its admin socket.
type AdminClient struct {
	http *http.Client
}

// DialAdmin connects to the admin socket, or returns ErrNotRunning.
func DialAdmin(path string) (*AdminClient, error) {
	c, err := dialUnix(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ENOENT) {
			return nil, ErrNotRunning
		}
		return nil, err
	}
	_ = c.Close()
	return &AdminClient{http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		},
	}}}, nil
}

// Do sends one admin request.
func (c *AdminClient) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://airlockd"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var e map[string]string
		if json.Unmarshal(data, &e) == nil && e["error"] != "" {
			return errors.New(e["error"])
		}
		return fmt.Errorf("admin socket: %s", resp.Status)
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
