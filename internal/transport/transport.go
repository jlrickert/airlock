// Package transport defines how airlockd reaches a connection's server and
// runs the airlock-runner there.
package transport

import (
	"context"
	"errors"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
)

// Errors a transport returns, checked with errors.Is. The wrapped detail
// is for the audit log only; agents see a neutral code.
var (
	// ErrUnreachable: the server could not be reached.
	ErrUnreachable = errors.New("server unreachable")
	// ErrAuth: the server refused the stored credential. It trips the
	// connection's breaker.
	ErrAuth = errors.New("authentication failed")
	// ErrHostKey: the server's host key does not match the pinned key, or
	// no key is pinned.
	ErrHostKey = errors.New("host key mismatch")
	// ErrBreaker: the connection's breaker is open.
	ErrBreaker = errors.New("connection breaker open")
	// ErrRunner: placing or running the runner failed.
	ErrRunner = errors.New("runner failed")
)

// Transport runs runner requests on a connection.
type Transport interface {
	// Run sends one request to the runner on the connection's server.
	Run(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error)
	// Test logs in, places the runner and probes it.
	Test(ctx context.Context, conn store.Connection) (Report, error)
	// Uninstall removes everything airlock placed in the account's home.
	Uninstall(ctx context.Context, conn store.Connection) error
}

// Runner statuses in a Report.
const (
	RunnerCurrent   = "current"   // kept runner already matched
	RunnerInstalled = "installed" // kept runner was missing and was uploaded
	RunnerReplaced  = "replaced"  // kept runner differed and was replaced
	RunnerUploaded  = "uploaded"  // ephemeral runner uploaded for this call
)

// Report is the result of Test.
type Report struct {
	Connection   string          `json:"connection"`
	Arch         string          `json:"arch"`
	RunnerMode   string          `json:"runner_mode"`
	RunnerStatus string          `json:"runner_status"`
	RunnerSHA256 string          `json:"runner_sha256"`
	Probe        *protocol.Probe `json:"probe,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
}
