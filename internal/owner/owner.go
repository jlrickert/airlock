// Package owner is what the owner may change, or take out of the vault,
// whichever way they come in: the API (and the CLI on it), the web GUI,
// the admin socket. Each is one method that takes who is acting, holds
// the rules every way in shares, and writes one audit record. The
// front-ends decode, call and render.
package owner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Service makes the owner's changes.
type Service struct {
	Store *store.Store
	Vault *vault.State
	// Transport reaches servers to test them and remove the runner; nil
	// cannot.
	Transport transport.Admin
	// FetchHostKey reads a server's host key for pinning; nil cannot.
	FetchHostKey func(ctx context.Context, host string, port int) (ssh.PublicKey, error)
	// Access issues the owner's grants; Live ends what is open.
	Access *access.Authority
	Live   *live.Registry
	// Tunnels and Shells hold their limits; nil turns tunnels, or shells,
	// off.
	Tunnels *tunnel.Service
	Shells  *shell.Service
	// Databases works on databases; nil turns that off.
	Databases *database.Service
	// Recordings holds shell recordings; nil has none.
	Recordings *recording.Store
	// SSHEndpoint describes the SSH endpoint; nil when it is off.
	// SSHCertMaxTTL is the longest certificate it issues; zero means
	// wire.MaxSSHCertTTL.
	SSHEndpoint   *wire.SSHEndpointInfo
	SSHCertMaxTTL time.Duration
	// Audit receives one record per change; nil drops them.
	Audit *audit.Log
	// Limit slows wrong vault secrets; nil makes one.
	Limit *passwd.Limiter
	// Now is the clock; nil is time.Now.
	Now func() time.Time

	limitOnce sync.Once
	// recPasses are the passes to read a recording.
	recPasses access.Passes
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) limiter() *passwd.Limiter {
	s.limitOnce.Do(func() {
		if s.Limit == nil {
			s.Limit = passwd.NewLimiter(nil)
		}
	})
	return s.Limit
}

// record writes the audit record of one change. target is the connection
// it happened on, subject what was changed when that is not the
// connection.
func (s *Service) record(typ string, who audit.Actor, target, subject string, err error, attrs ...any) {
	s.Audit.Record(audit.Event{Type: typ, Actor: who, Target: target, Subject: subject, Err: err, Attrs: attrs})
}

// Error is a refusal: what was wrong, in words the caller may show, and
// the wire code that answers it.
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func refuse(code, format string, args ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, args...)}
}

func badRequest(format string, args ...any) error {
	return refuse(wire.CodeBadRequest, format, args...)
}

// Refusals the front-ends name.
var (
	errNoTransport   = badRequest("this gateway cannot reach servers")
	errNoTunnels     = refuse(wire.CodeNotFound, "tunnels are not enabled on this gateway")
	errNoShells      = refuse(wire.CodeNotFound, "shells are not enabled on this gateway")
	errNoSSHEndpoint = refuse(wire.CodeNotFound, "the SSH endpoint is not enabled on this gateway (ssh_endpoint in airlockd.json)")
)

// Code classifies an error from a change: the wire code a front-end
// answers it with, or "" for none. Anything it does not know is
// wire.CodeInternal, whose message is for the gateway's log, not the
// caller.
func Code(err error) string {
	if err == nil {
		return ""
	}
	var e *Error
	var pe *spec.ProblemError
	switch {
	case errors.As(err, &e):
		return e.Code
	case errors.As(err, &pe), errors.Is(err, store.ErrInvalid), errors.Is(err, store.ErrLastPasskey),
		errors.Is(err, sshkey.ErrPassphrase), errors.Is(err, sshkey.ErrInvalid):
		return wire.CodeInvalid
	case errors.Is(err, store.ErrNotFound):
		return wire.CodeNotFound
	case errors.Is(err, store.ErrExists):
		return wire.CodeConflict
	case errors.Is(err, store.ErrStale):
		return wire.CodeStale
	case errors.Is(err, store.ErrInUse):
		return wire.CodeInUse
	case errors.Is(err, vault.ErrSealed):
		return wire.CodeSealed
	case errors.Is(err, transport.ErrUnreachable):
		return wire.CodeUnreachable
	case errors.Is(err, transport.ErrAuth):
		return wire.CodeAuthFailed
	case errors.Is(err, transport.ErrHostKey):
		return wire.CodeHostKey
	case errors.Is(err, transport.ErrBreaker):
		return wire.CodeBreaker
	case errors.Is(err, transport.ErrRunner):
		return wire.CodeRunner
	}
	if code := database.Code(err); code != "" {
		return code
	}
	return wire.CodeInternal
}

// Problems are an error's problems as a list: a definition's, or the one
// message.
func Problems(err error) []string {
	var pe *spec.ProblemError
	if errors.As(err, &pe) {
		return pe.Problems
	}
	return nil
}

// ToolRunner runs a tool on one connection through the agents' call path,
// as the owner. The gateway is one.
type ToolRunner interface {
	RunAsOwner(ctx context.Context, who audit.Actor, tool, connection string, params map[string]json.RawMessage, dryRun bool) (isError bool, result json.RawMessage, err error)
	// ToolsFor lists what a token's scope resolves to now.
	ToolsFor(tok store.Token) ([]store.ToolInfo, error)
	// ReadOutput reads a page of output kept from an owner's run, as
	// read_output does for an agent.
	ReadOutput(id, stream string, offset, length int) (json.RawMessage, bool)
}
