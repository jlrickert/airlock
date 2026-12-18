// Package protocol is the JSON exchanged between airlockd and
// airlock-runner: one request on the runner's stdin, one response on its
// stdout.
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

// Request is everything the runner needs for one call.
type Request struct {
	V         int    `json:"v"`
	Op        string `json:"op"`
	RequestID string `json:"request_id"`

	// run
	Tool        *spec.Definition `json:"tool,omitempty"`
	Interpreter []string         `json:"interpreter,omitempty"`
	Script      []byte           `json:"script,omitempty"`

	// builtin
	Builtin string            `json:"builtin,omitempty"`
	Roots   map[string]string `json:"roots,omitempty"`

	// run and builtin
	Params map[string]json.RawMessage `json:"params,omitempty"`
	DryRun bool                       `json:"dry_run,omitempty"`
	Vars   map[string]string          `json:"vars,omitempty"`

	// probe
	Interpreters []string `json:"interpreters,omitempty"`
}

// Response is the runner's single answer.
type Response struct {
	V          int    `json:"v"`
	OK         bool   `json:"ok"`
	RequestID  string `json:"request_id,omitempty"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	Truncated  bool   `json:"truncated"`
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
