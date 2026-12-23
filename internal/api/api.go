// Package api is the owner's JSON API under /api/v1. It is used by the
// airlock CLI to manage scripts, connections, credentials, tokens,
// breakers and the vault. Only owner credentials are accepted; agent tokens
// are refused. Owner credentials are owner tokens, and CLI session tokens
// from an approved device login.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// MaxBody bounds request bodies.
const MaxBody = 4 << 20

// Server serves the API.
type Server struct {
	// Owner makes every change, and holds what the API reads: the store
	// and vault, grants, what is open, recordings.
	Owner *owner.Service
	// Tools runs a tool as the owner (airlock tool run).
	Tools owner.ToolRunner
	// Records holds recent audit records for GET /audit; nil serves none.
	Records *audit.Ring
	Log     *slog.Logger
	// Devices holds pending device logins; WebURL is the GUI's base URL,
	// where they are approved. Without either, device login is off.
	Devices *approval.Devices
	WebURL  string
	// Approvals holds changes waiting for the owner's passkey; nil never
	// holds one. Changes are held while the owner has a passkey and has
	// not turned approval off.
	Approvals *approval.Queue
	// Limit slows device-login attempts per address; nil makes one.
	Limit *passwd.Limiter

	limitOnce sync.Once
}

func (s *Server) limiter() *passwd.Limiter {
	s.limitOnce.Do(func() {
		if s.Limit == nil {
			s.Limit = passwd.NewLimiter(nil)
		}
	})
	return s.Limit
}

// who is the caller, for the audit record: the owner token the request
// carries, or its CLI session.
func who(r *http.Request) audit.Actor {
	tok, _ := tokenFrom(r.Context())
	return audit.Actor{Name: tok.Name, Kind: access.KindOwner, Via: audit.ViaAPI, Addr: remoteHost(r)}
}

type tokenKey struct{}

func tokenFrom(ctx context.Context) (store.Token, bool) {
	t, ok := ctx.Value(tokenKey{}).(store.Token)
	return t, ok
}

func remoteHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

type handler func(w http.ResponseWriter, r *http.Request) error

// Handler returns the API's HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.Log == nil {
		s.Log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	route := func(pattern string, h handler) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.Handle(method+" "+wire.Prefix+path, s.auth(h))
	}

	route("GET /status", s.status)
	route("GET /session", s.getSession)
	route("DELETE /session", s.endSession)
	route("GET /approvals/{id}", s.getApproval)
	mux.Handle("POST "+wire.Prefix+"/device", s.public(s.startDevice))
	mux.Handle("POST "+wire.Prefix+"/device/token", s.public(s.deviceToken))

	route("GET /scripts", s.listScripts)
	route("POST /scripts", s.createScript)
	route("POST /scripts/validate", s.validateScript)
	route("GET /scripts/{name}", s.getScript)
	route("PUT /scripts/{name}", s.updateScript)
	route("DELETE /scripts/{name}", s.deleteScript)
	route("GET /scripts/{name}/history", s.scriptHistory)
	route("POST /scripts/{name}/rollback", s.rollbackScript)
	route("GET /script-types", s.scriptTypes)

	route("GET /builtins", s.listBuiltins)
	route("GET /builtins/{name}", s.getBuiltin)

	route("GET /tags", s.listTags)
	route("GET /connections", s.listConnections)
	route("POST /connections", s.createConnection)
	route("GET /connections/{name}", s.getConnection)
	route("PUT /connections/{name}", s.updateConnection)
	route("DELETE /connections/{name}", s.deleteConnection)
	route("POST /connections/{name}/test", s.testConnection)
	route("POST /connections/{name}/uninstall", s.uninstallConnection)
	route("PUT /connections/{name}/secrets/{secret}", s.setSecret)
	route("DELETE /connections/{name}/secrets/{secret}", s.deleteSecret)
	route("POST /hostkeys", s.fetchHostKey)
	route("POST /connections/import", s.importConnections)

	route("POST /tools/{name}/run", s.runTool)
	route("GET /outputs/{id}", s.readOutput)

	route("GET /credentials", s.listCredentials)
	route("POST /credentials", s.createCredential)
	route("GET /credentials/{name}", s.getCredential)
	route("POST /credentials/import", s.importCredentials)
	route("POST /credentials/export", s.exportCredentials)
	route("DELETE /credentials/{name}", s.deleteCredential)

	route("GET /tokens", s.listTokens)
	route("POST /tokens", s.createToken)
	route("GET /tokens/{name}", s.getToken)
	route("GET /tokens/{name}/tools", s.tokenTools)
	route("PUT /tokens/{name}", s.updateToken)
	route("DELETE /tokens/{name}", s.revokeToken)

	route("GET /dbservers", s.listDatabaseServers)
	route("POST /dbservers", s.createDatabaseServer)
	route("GET /dbservers/{name}", s.getDatabaseServer)
	route("PUT /dbservers/{name}", s.updateDatabaseServer)
	route("DELETE /dbservers/{name}", s.deleteDatabaseServer)
	route("PUT /dbservers/{name}/password", s.setDatabasePassword)
	route("GET /dbservers/{name}/rules", s.databaseServerRules)
	route("GET /dbservers/{name}/databases", s.listDatabases)
	route("POST /dbservers/{name}/test", s.testDatabaseServer)
	route("GET /dbpolicies", s.listDatabasePolicies)
	route("POST /dbpolicies", s.createDatabasePolicy)
	route("GET /dbpolicies/{name}", s.getDatabasePolicy)
	route("PUT /dbpolicies/{name}", s.updateDatabasePolicy)
	route("DELETE /dbpolicies/{name}", s.deleteDatabasePolicy)
	route("POST /databases", s.makeDatabase)
	route("GET /databases/contents", s.databaseContents)
	route("GET /databases/rules", s.databaseRules)
	route("GET /jobs", s.listJobs)
	route("POST /jobs/{kind}", s.startJob)
	route("POST /jobs/{kind}/plan", s.planJob)
	route("GET /jobs/{id}", s.getJob)
	route("DELETE /jobs/{id}", s.stopJob)
	route("GET /backups", s.listBackups)
	route("GET /backups/{id}", s.getBackup)
	route("DELETE /backups/{id}", s.deleteBackup)

	route("GET /breakers", s.listBreakers)
	route("DELETE /breakers/{name}", s.resetBreaker)

	route("GET /audit", s.auditRecords)

	route("GET /tunnels", s.listTunnels)
	route("POST /tunnels", s.createTunnel)
	route("DELETE /tunnels/{id}", s.deleteTunnel)
	route("DELETE /tunnels/open/{id}", s.endTunnel)

	route("GET /shells", s.listShells)
	route("POST /shells", s.createShell)
	route("DELETE /shells/open/{id}", s.endShell)
	route("GET /sshlogins", s.listSSHLogins)
	route("DELETE /sshlogins/{id}", s.endSSHLogin)
	route("GET /recordings", s.listRecordings)
	route("POST /recordings/{id}/access", s.recordingAccess)
	route("GET /recordings/{id}", s.getRecording)

	route("GET /sshkeys", s.listSSHKeys)
	route("POST /sshkeys", s.addSSHKey)
	route("DELETE /sshkeys/{name}", s.deleteSSHKey)
	route("GET /sshcerts", s.listSSHCerts)
	route("POST /sshcerts", s.issueSSHCert)
	route("DELETE /sshcerts/{serial}", s.revokeSSHCert)

	route("GET /settings", s.getSettings)
	route("PUT /settings", s.putSettings)

	route("GET /vault", s.vaultStatus)
	route("POST /vault/unlock", s.unlockVault)

	mux.Handle(wire.Prefix+"/", s.auth(func(http.ResponseWriter, *http.Request) error {
		return &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound, Message: "no such endpoint"}}
	}))
	return mux
}

// auth accepts owner tokens and CLI session tokens and puts the token in
// the request context.
func (s *Server) auth(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var tok store.Token
		var err error
		if ok {
			tok, err = s.Owner.Store.LookupToken(strings.TrimSpace(secret))
		}
		if !ok || err != nil || (tok.Kind != store.TokenOwner && tok.Kind != store.TokenCLI) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="airlock"`)
			writeJSON(w, http.StatusUnauthorized, map[string]wire.Error{"error": {Code: wire.CodeUnauthorized, Message: "owner credentials required"}})
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), tokenKey{}, tok))
		held, err := s.approvalRequired(r)
		switch {
		case err != nil:
		case held:
			err = s.hold(w, r, tok, h)
		default:
			err = h(w, r)
		}
		if err != nil {
			s.writeError(w, r, err)
		}
	})
}

type httpError struct {
	status int
	body   wire.Error
}

func (e *httpError) Error() string { return e.body.Message }

func badRequest(format string, args ...any) error {
	return &httpError{status: http.StatusBadRequest, body: wire.Error{Code: wire.CodeBadRequest, Message: fmt.Sprintf(format, args...)}}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSON(w, he.status, map[string]wire.Error{"error": he.body})
		return
	}
	code := owner.Code(err)
	e := wire.Error{Code: code, Message: err.Error(), Problems: owner.Problems(err)}
	if code == wire.CodeInternal {
		s.Log.Error("api", "method", r.Method, "path", r.URL.Path, "err", err)
		e.Message = "internal error"
	}
	writeJSON(w, Status(code), map[string]wire.Error{"error": e})
}

// Status is the HTTP status the API answers an error code with.
func Status(code string) int {
	switch code {
	case wire.CodeBadRequest, wire.CodeInvalid:
		return http.StatusBadRequest
	case wire.CodeUnauthorized:
		return http.StatusForbidden
	case wire.CodeAccessRequired:
		return http.StatusForbidden
	case wire.CodeNotFound:
		return http.StatusNotFound
	case wire.CodeConflict, wire.CodeInUse, wire.CodeStale:
		return http.StatusConflict
	case wire.CodeBusy, wire.CodeRateLimited:
		return http.StatusTooManyRequests
	case wire.CodeSealed:
		return http.StatusServiceUnavailable
	case wire.CodeUnreachable, wire.CodeAuthFailed, wire.CodeHostKey, wire.CodeBreaker, wire.CodeRunner, wire.CodeDatabase:
		return http.StatusBadGateway
	}
	return http.StatusInternalServerError
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func ok(w http.ResponseWriter, v any) error {
	writeJSON(w, http.StatusOK, v)
	return nil
}

func created(w http.ResponseWriter, v any) error {
	writeJSON(w, http.StatusCreated, v)
	return nil
}

func noContent(w http.ResponseWriter) error {
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// decode reads exactly one JSON value with no unknown fields.
func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return badRequest("request body larger than %d bytes", MaxBody)
		}
		return badRequest("request body: %v", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return badRequest("request body: trailing data")
	}
	return nil
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
