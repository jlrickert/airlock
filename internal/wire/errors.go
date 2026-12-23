package wire

// Prefix is where the API is mounted.
const Prefix = "/api/v1"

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
	CodeStale        = "stale"
	CodeInUse        = "in_use"
	CodeSealed       = "vault_sealed"
	CodeUnreachable  = "unreachable"
	CodeAuthFailed   = "auth_failed"
	CodeHostKey      = "host_key_mismatch"
	CodeBreaker      = "breaker_open"
	CodeRunner       = "runner_failed"
	CodeInternal     = "internal"
	// CodeDatabase is a database server, or a client program, that refused
	// or failed.
	CodeDatabase = "database_failed"
	// CodeAccessRequired is a recording read without its pass.
	CodeAccessRequired = "access_required"
	// Limits and unreachable servers.
	CodeBusy        = "busy"
	CodeUnavailable = "target_unavailable"
	CodeRateLimited = "rate_limited"
)
