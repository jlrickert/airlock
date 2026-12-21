package wire

import (
	"encoding/json"
	"time"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
)

// ScriptSave is the body to create or update a script. Base, when set,
// is the latest version the edit started from: if another was saved
// since, the update is refused with CodeStale.
type ScriptSave struct {
	Definition spec.Definition `json:"definition"`
	Body       string          `json:"body"`
	Note       string          `json:"note,omitempty"`
	Base       int             `json:"base,omitempty"`
}

// ScriptSummary is one row of the script list.
type ScriptSummary struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	Description string `json:"description"`
	Writes      bool   `json:"writes"`
	Fanout      bool   `json:"fanout"`
	Stream      bool   `json:"stream,omitempty"`
	// Tags are the script's own tags plus the automatic ones.
	Tags    []string  `json:"tags,omitempty"`
	Current int       `json:"current"`
	Latest  int       `json:"latest"`
	Updated time.Time `json:"updated"`
}

// ScriptVersion is one version of a script, with its body as text.
type ScriptVersion struct {
	Version    int             `json:"version"`
	Definition spec.Definition `json:"definition"`
	Body       string          `json:"body,omitempty"`
	SHA256     string          `json:"sha256"`
	Note       string          `json:"note,omitempty"`
	Created    time.Time       `json:"created"`
}

// ScriptView is a script with one of its versions.
type ScriptView struct {
	Name    string        `json:"name"`
	Current int           `json:"current"`
	Latest  int           `json:"latest"`
	Version ScriptVersion `json:"version"`
}

// RollbackRequest names the version to make current.
type RollbackRequest struct {
	Version int `json:"version"`
}

// ScriptType is a script type and its default interpreter.
type ScriptType struct {
	Type        string   `json:"type"`
	Interpreter []string `json:"interpreter,omitempty"`
}

// BuiltinInfo is a built-in tool with the tags a token's tool tags see.
type BuiltinInfo struct {
	*builtin.Tool
	Tags []string `json:"tags"`
}

// ToolRun runs a tool on one connection as the owner.
type ToolRun struct {
	Connection string                     `json:"connection"`
	Params     map[string]json.RawMessage `json:"params,omitempty"`
	DryRun     bool                       `json:"dry_run,omitempty"`
}

// ToolRunResult is what the agent would have seen.
type ToolRunResult struct {
	IsError bool            `json:"is_error"`
	Result  json.RawMessage `json:"result"`
}
