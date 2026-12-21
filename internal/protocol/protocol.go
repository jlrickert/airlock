// Package protocol is what airlockd and airlock-runner say to each other:
// one request on the runner's stdin and one response on its stdout, how
// each is framed, and what a run request means as a command to execute.
package protocol

import (
	"encoding/json"

	"github.com/jlrickert/airlock/internal/spec"
)

// Version is the protocol version.
const Version = 1

// MaxRequest is the largest request the runner reads.
const MaxRequest = 4 << 20

// Operations.
const (
	OpRun     = "run"
	OpBuiltin = "builtin"
	OpProbe   = "probe"
)

// Mark is the line that says where output proper starts: airlockd drops
// everything before it (what the account's shell startup files printed).
const Mark = "airlock-out-7f3a9c1e"

// RelayReady is what "airlock-runner relay" prints after Mark: where it
// listens for a striped tunnel's lanes.
type RelayReady struct {
	V      int    `json:"v"`
	Socket string `json:"socket"`
}

// Request is everything the runner needs for one call.
type Request struct {
	V         int    `json:"v"`
	Op        string `json:"op"`
	RequestID string `json:"request_id"`

	// run
	Tool        *spec.Definition `json:"tool,omitempty"`
	Interpreter []string         `json:"interpreter,omitempty"`
	Script      []byte           `json:"script,omitempty"`

	// KeepOutput raises the run's output cap above the tool's max_output,
	// so airlockd can keep the whole output (at most spec.MaxKeepOutput).
	KeepOutput int64 `json:"keep_output,omitempty"`

	// builtin
	Builtin string            `json:"builtin,omitempty"`
	Roots   map[string]string `json:"roots,omitempty"`

	// run and builtin
	Params map[string]json.RawMessage `json:"params,omitempty"`
	DryRun bool                       `json:"dry_run,omitempty"`
	Vars   map[string]string          `json:"vars,omitempty"`
	// Secrets are the connection's secrets, opened by the transport; the
	// script gets them as AIRLOCK_SECRET_NAME.
	Secrets map[string]string `json:"secrets,omitempty"`

	// probe
	Interpreters []string `json:"interpreters,omitempty"`
}

// Response is the runner's single answer.
type Response struct {
	V         int    `json:"v"`
	OK        bool   `json:"ok"`
	RequestID string `json:"request_id,omitempty"`
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr"`
	TimedOut  bool   `json:"timed_out"`
	Truncated bool   `json:"truncated"`
	// NextOffset is where the next page of a built-in's results starts,
	// when limit cut them (find, grep).
	NextOffset int    `json:"next_offset,omitempty"`
	DurationMS int64  `json:"duration_ms"`
	Error      *Error `json:"error,omitempty"`

	// probe
	Probe *Probe `json:"probe,omitempty"`
}

// Error is a refusal or failure before or around running the tool.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error codes.
const (
	CodeBadRequest        = "bad_request"
	CodeUnknownTool       = "unknown_tool"
	CodeInvalidDefinition = "invalid_definition"
	CodeInterpreter       = "interpreter_rejected"
	CodeInvalidParams     = "invalid_params"
	CodeDryRunUnsupported = "dry_run_unsupported"
	CodeUnknownRoot       = "unknown_root"
	CodeNotFound          = "not_found"
	CodeInternal          = "internal"
)

// Probe reports the runner and the state of interpreters on the server.
type Probe struct {
	Version      string              `json:"version"`
	Arch         string              `json:"arch"`
	Builtins     []string            `json:"builtins"`
	Interpreters []InterpreterStatus `json:"interpreters"`
}

// InterpreterStatus says whether an interpreter is usable.
type InterpreterStatus struct {
	Path   string `json:"path"`
	OK     bool   `json:"ok"`
	Reason string `json:"reason,omitempty"`
}

// Fail builds an error response.
func Fail(id, code, msg string) Response {
	return Response{V: Version, OK: false, RequestID: id, Error: &Error{Code: code, Message: msg}}
}
