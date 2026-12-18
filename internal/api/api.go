// Package api is the owner's JSON API under /api/v1. It is used by the
// airlock CLI (and later the web GUI) to manage scripts, groups,
// connections, credentials, tokens, breakers and the vault. Only owner
// credentials are accepted; agent tokens are refused.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
)

// Prefix is where the API is mounted.
const Prefix = "/api/v1"

// MaxBody bounds request bodies.
const MaxBody = 4 << 20

// Server serves the API.
type Server struct {
	Store     *store.Store
	Vault     *vault.State
	Transport transport.Transport
	// FetchHostKey reads a server's host key for pinning.
	FetchHostKey func(ctx context.Context, host string, port int) (ssh.PublicKey, error)
	// Tools runs a tool as the owner (airlock tool run).
	Tools ToolRunner
	// Audit holds recent audit records for GET /audit; nil serves none.
	Audit *audit.Ring
	Log   *slog.Logger
}

// ToolRunner runs a tool on one connection through the agent call path.
type ToolRunner interface {
	RunAsOwner(ctx context.Context, tool, connection string, params map[string]json.RawMessage, dryRun bool) (isError bool, result json.RawMessage, err error)
}

// Error is the error body: {"error": {...}}.
type Error struct {
	Code     string   `json:"code"`
	Message  string   `json:"message"`
	Problems []string `json:"problems,omitempty"`
}

// Error codes.
const (
	CodeUnauthorized = "unauthorized"
	CodeBadRequest   = "bad_request"
	CodeInvalid      = "invalid"
	CodeNotFound     = "not_found"
	CodeConflict     = "conflict"
	CodeInUse        = "in_use"
	CodeSealed       = "vault_sealed"
	CodeUnreachable  = "unreachable"
	CodeAuthFailed   = "auth_failed"
	CodeHostKey      = "host_key_mismatch"
	CodeBreaker      = "breaker_open"
	CodeRunner       = "runner_failed"
	CodeInternal     = "internal"
)

type handler func(w http.ResponseWriter, r *http.Request) error

// Handler returns the API's HTTP handler.
func (s *Server) Handler() http.Handler {
	if s.Log == nil {
		s.Log = slog.New(slog.DiscardHandler)
	}
	mux := http.NewServeMux()
	route := func(pattern string, h handler) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.Handle(method+" "+Prefix+path, s.auth(h))
	}

	route("GET /status", s.status)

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

	route("GET /groups", s.listGroups)
	route("POST /groups", s.createGroup)
	route("GET /groups/{name}", s.getGroup)
	route("PUT /groups/{name}", s.updateGroup)
	route("DELETE /groups/{name}", s.deleteGroup)

	route("GET /connections", s.listConnections)
	route("POST /connections", s.createConnection)
	route("GET /connections/{name}", s.getConnection)
	route("PUT /connections/{name}", s.updateConnection)
	route("DELETE /connections/{name}", s.deleteConnection)
	route("POST /connections/{name}/test", s.testConnection)
	route("POST /connections/{name}/uninstall", s.uninstallConnection)
	route("POST /hostkeys", s.fetchHostKey)
	route("POST /connections/import", s.importConnections)

	route("POST /tools/{name}/run", s.runTool)

	route("GET /credentials", s.listCredentials)
	route("POST /credentials", s.createCredential)
	route("GET /credentials/{name}", s.getCredential)
	route("POST /credentials/import", s.importCredentials)
	route("POST /credentials/export", s.exportCredentials)
	route("DELETE /credentials/{name}", s.deleteCredential)

	route("GET /tokens", s.listTokens)
	route("POST /tokens", s.createToken)
	route("GET /tokens/{name}", s.getToken)
	route("PUT /tokens/{name}", s.updateToken)
	route("DELETE /tokens/{name}", s.revokeToken)

	route("GET /breakers", s.listBreakers)
	route("DELETE /breakers/{name}", s.resetBreaker)

	route("GET /audit", s.auditRecords)

	route("GET /vault", s.vaultStatus)
	route("POST /vault/unlock", s.unlockVault)

	mux.Handle(Prefix+"/", s.auth(func(http.ResponseWriter, *http.Request) error {
		return &httpError{status: http.StatusNotFound, body: Error{Code: CodeNotFound, Message: "no such endpoint"}}
	}))
	return mux
}

// auth accepts only owner tokens.
func (s *Server) auth(h handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		var tok store.Token
		var err error
		if ok {
			tok, err = s.Store.LookupToken(strings.TrimSpace(secret))
		}
		if !ok || err != nil || tok.Kind != store.TokenOwner {
			w.Header().Set("WWW-Authenticate", `Bearer realm="airlock"`)
			writeJSON(w, http.StatusUnauthorized, map[string]Error{"error": {Code: CodeUnauthorized, Message: "owner credentials required"}})
			return
		}
		if err := h(w, r); err != nil {
			s.writeError(w, r, err)
		}
	})
}

type httpError struct {
	status int
	body   Error
}

func (e *httpError) Error() string { return e.body.Message }

func badRequest(format string, args ...any) error {
	return &httpError{status: http.StatusBadRequest, body: Error{Code: CodeBadRequest, Message: fmt.Sprintf(format, args...)}}
}

func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var he *httpError
	if errors.As(err, &he) {
		writeJSON(w, he.status, map[string]Error{"error": he.body})
		return
	}
	e := Error{Message: err.Error()}
	status := http.StatusInternalServerError
	var pe *spec.ProblemError
	switch {
	case errors.As(err, &pe):
		status, e.Code, e.Problems = http.StatusBadRequest, CodeInvalid, pe.Problems
	case errors.Is(err, store.ErrInvalid), errors.Is(err, sshkey.ErrPassphrase), errors.Is(err, sshkey.ErrInvalid):
		status, e.Code = http.StatusBadRequest, CodeInvalid
	case errors.Is(err, store.ErrNotFound):
		status, e.Code = http.StatusNotFound, CodeNotFound
	case errors.Is(err, store.ErrExists):
		status, e.Code = http.StatusConflict, CodeConflict
	case errors.Is(err, store.ErrInUse):
		status, e.Code = http.StatusConflict, CodeInUse
	case errors.Is(err, vault.ErrSealed):
		status, e.Code = http.StatusServiceUnavailable, CodeSealed
	case errors.Is(err, transport.ErrUnreachable):
		status, e.Code = http.StatusBadGateway, CodeUnreachable
	case errors.Is(err, transport.ErrAuth):
		status, e.Code = http.StatusBadGateway, CodeAuthFailed
	case errors.Is(err, transport.ErrHostKey):
		status, e.Code = http.StatusBadGateway, CodeHostKey
	case errors.Is(err, transport.ErrBreaker):
		status, e.Code = http.StatusBadGateway, CodeBreaker
	case errors.Is(err, transport.ErrRunner):
		status, e.Code = http.StatusBadGateway, CodeRunner
	default:
		s.Log.Error("api", "method", r.Method, "path", r.URL.Path, "err", err)
		e.Code, e.Message = CodeInternal, "internal error"
	}
	writeJSON(w, status, map[string]Error{"error": e})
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
