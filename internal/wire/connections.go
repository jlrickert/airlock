package wire

import (
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
)

// ConnectionFileItem is one entry of a connection import file: a
// connection, optionally with the host key fingerprint to expect instead
// of a pinned host_key.
type ConnectionFileItem struct {
	store.Connection
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
}

// ConnectionImport creates or replaces connections, all or nothing.
type ConnectionImport struct {
	Items   []ConnectionFileItem `json:"items"`
	Replace bool                 `json:"replace,omitempty"`
}

// ImportSummary lists what an import did.
type ImportSummary struct {
	Results []store.ImportResult `json:"results"`
}

// SecretSet sets a connection secret. The value is never returned: no
// endpoint reads it back.
type SecretSet struct {
	Value string `json:"value"`
}

// HostKeyRequest names a server whose host key to read.
type HostKeyRequest struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

// HostKey is a server's host key, for confirmation before pinning.
type HostKey struct {
	HostKey     string `json:"host_key"`
	Fingerprint string `json:"fingerprint"`
}

// Report is the result of Test.
type TestReport struct {
	Connection   string          `json:"connection"`
	Arch         string          `json:"arch"`
	RunnerMode   string          `json:"runner_mode"`
	RunnerStatus string          `json:"runner_status"`
	RunnerSHA256 string          `json:"runner_sha256"`
	Probe        *protocol.Probe `json:"probe,omitempty"`
	DurationMS   int64           `json:"duration_ms"`
}

// Runner statuses in a Report.
const (
	RunnerCurrent   = "current"   // kept runner already matched
	RunnerInstalled = "installed" // kept runner was missing and was uploaded
	RunnerReplaced  = "replaced"  // kept runner differed and was replaced
	RunnerUploaded  = "uploaded"  // ephemeral runner uploaded for this call
	RunnerNone      = "none"      // runner mode none: nothing is placed
)

// DatabaseServerCreate records a database server, with the password to log
// in with.
type DatabaseServerCreate struct {
	store.DatabaseServer
	Password string `json:"password,omitempty"`
}
