package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/spec"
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

// RekeyResponse names the KDF the vault's keys are sealed with now.
type RekeyResponse struct {
	KDF string `json:"kdf"`
}

type admin struct {
	st  *store.Store
	vs  *vault.State
	own *owner.Service
	log *slog.Logger
	// info is set when a daemon serves the socket; nil for commands that
	// open the state file themselves.
	info *daemonInfo
}

// newAdmin is the admin of a state file, recording to events.
func newAdmin(st *store.Store, vs *vault.State, events *audit.Log, log *slog.Logger, info *daemonInfo) admin {
	return admin{st: st, vs: vs, own: &owner.Service{Store: st, Vault: vs, Audit: events}, log: log, info: info}
}

// adminActor is whoever is on the gateway's machine with the socket.
var adminActor = audit.Actor{Name: audit.Owner, Kind: access.KindOwner, Via: audit.ViaAdmin}

func (a admin) ownerToken(req OwnerTokenRequest) (OwnerTokenResponse, error) {
	var expires time.Time
	if req.Expires != "" && req.Expires != "0" {
		d, err := spec.ParseDuration(req.Expires)
		if err != nil {
			return OwnerTokenResponse{}, err
		}
		if d > 0 {
			expires = time.Now().UTC().Add(d)
		}
	}
	t, secret, err := a.own.CreateOwnerToken(adminActor, req.Name, expires)
	if err != nil {
		return OwnerTokenResponse{}, err
	}
	return OwnerTokenResponse{Name: t.Name, Secret: secret, Expires: t.Expires}, nil
}

func (a admin) rekey(newSecret string) (RekeyResponse, error) {
	kdf, err := a.own.Rekey(adminActor, []byte(newSecret))
	return RekeyResponse{KDF: kdf}, err
}

// PasswordRequest sets the owner's web password.
type PasswordRequest struct {
	Password string `json:"password"`
}

// setPassword sets the owner's password. Existing web sessions end. TOTP
// is sealed under the old password, which this break-glass path does not
// know, so it is turned off.
func (a admin) setPassword(pw string) error { return a.own.SetPassword(adminActor, pw) }

func (a admin) resetFactors() error { return a.own.ResetFactors(adminActor) }

func adminHandler(a admin) http.Handler {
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
	mux.HandleFunc("GET /daemon", func(w http.ResponseWriter, _ *http.Request) {
		if a.info == nil {
			reply(w, nil, errors.New("no daemon status here"))
			return
		}
		s, err := a.daemonStatus()
		reply(w, s, err)
	})
	mux.HandleFunc("GET /backup", a.serveBackup)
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
	return mux
}
