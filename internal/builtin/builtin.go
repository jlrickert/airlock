// Package builtin describes the tools built into airlock: the ones the
// gateway answers itself, and the read-only filesystem tools built into the
// runner. Their parameters are checked with the same schema rules as
// scripts. Paths are always relative to a named root that the connection
// defines; an agent never sees where a root is.
package builtin

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/jlrickert/airlock/internal/spec"
)

// Tool is one built-in tool.
type Tool struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Params      spec.Schema  `json:"params"`
	Output      *spec.Output `json:"output,omitempty"`
}

// Limits shared by the implementations.
const (
	MaxReadBytes   = 1 << 20
	MaxTailLines   = 5000
	MaxResults     = 1000
	MaxDepth       = 16
	MaxWalkEntries = 200000
	MaxGrepFile    = 16 << 20
)

var rootParam = `"root": {"type": "string", "pattern": "` + spec.ShortNameRe.String() + `", "maxLength": 32,
  "description": "Name of one of the target's roots (see list_targets)."}`

const offsetParam = `"offset": {"type": "integer", "minimum": 0, "maximum": 200000, "default": 0,
  "description": "Skip this many results: pass next_offset from a result that was cut off by limit."}`

const pathParam = `"path": {"type": "string", "pattern": "^[^\\x00]*$", "maxLength": 4096, "x-allowLeadingDash": true,
  "description": "Path relative to the root. Empty or \".\" means the root itself."}`

var defs = []string{
	`{"name": "list_dir", "description": "List the entries of a directory under a root, sorted by name. When there are more than limit, the result has next_offset; pass it as offset for the next page.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `,
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 500, "description": "Most entries to return."},
	    ` + offsetParam + `}},
	  "output": {"format": "json", "description": "{\"entries\": [{\"name\", \"type\", \"size\", \"mode\", \"mtime\"}], \"truncated\", \"next_offset\"}"}}`,
	`{"name": "stat", "description": "Type, size, permissions and modification time of one path under a root.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `}},
	  "output": {"format": "json", "description": "{\"name\", \"type\", \"size\", \"mode\", \"mtime\", \"link_target\"}"}}`,
	`{"name": "read_file", "description": "Read part of a text file under a root, by byte offset and length.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root", "path"], "properties": {` + rootParam + `,` + pathParam + `,
	    "offset": {"type": "integer", "minimum": 0, "maximum": 1099511627776, "default": 0, "description": "Byte offset to start at."},
	    "length": {"type": "integer", "minimum": 1, "maximum": 1048576, "default": 65536, "description": "Most bytes to read."}}},
	  "output": {"format": "text", "description": "The bytes read, as text."}}`,
	`{"name": "tail_file", "description": "The last lines of a text file under a root.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root", "path"], "properties": {` + rootParam + `,` + pathParam + `,
	    "lines": {"type": "integer", "minimum": 1, "maximum": 5000, "default": 200, "description": "How many lines from the end."}}},
	  "output": {"format": "lines", "description": "The last lines, oldest first."}}`,
	`{"name": "find", "description": "Find files and directories under a root by name pattern, in a stable order. Symbolic links are listed but not followed. When more match than limit, the result has next_offset; pass it as offset for the next page. A result that is truncated with no next_offset stopped at the walk's own bound: narrow path instead.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `,
	    "name": {"type": "string", "pattern": "^[^/\\x00]+$", "maxLength": 255, "x-allowLeadingDash": true, "description": "Glob for the base name, such as *.log."},
	    "type": {"type": "string", "enum": ["file", "dir", "symlink", "any"], "default": "any"},
	    "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "default": 6},
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200},
	    ` + offsetParam + `}},
	  "output": {"format": "lines", "description": "Matching paths relative to the root, one per line."}}`,
	`{"name": "grep", "description": "Search text files under a root for a regular expression (RE2 syntax), in a stable order. When more lines match than limit, the result has next_offset; pass it as offset for the next page.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root", "pattern"], "properties": {` + rootParam + `,` + pathParam + `,
	    "pattern": {"type": "string", "pattern": "(?s)^.+$", "maxLength": 1024, "x-allowLeadingDash": true, "description": "RE2 regular expression."},
	    "ignore_case": {"type": "boolean", "default": false},
	    "name": {"type": "string", "pattern": "^[^/\\x00]+$", "maxLength": 255, "x-allowLeadingDash": true, "description": "Only files whose base name matches this glob."},
	    "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "default": 6},
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200, "description": "Most matching lines."},
	    ` + offsetParam + `}},
	  "output": {"format": "lines", "description": "path:line:text for each match, path relative to the root."}}`,
	`{"name": "disk_usage", "description": "Bytes used under a path, and the size and free space of its filesystem.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `}},
	  "output": {"format": "json", "description": "{\"bytes\", \"files\", \"dirs\", \"truncated\", \"fs_total\", \"fs_free\", \"fs_available\"}"}}`,
	`{"name": "checksum", "description": "SHA-256 of a file under a root.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root", "path"], "properties": {` + rootParam + `,` + pathParam + `}},
	  "output": {"format": "json", "description": "{\"sha256\", \"size\"}"}}`,
}

var tools = map[string]*Tool{}

func init() {
	for _, js := range defs {
		var t Tool
		if err := json.Unmarshal([]byte(js), &t); err != nil {
			panic(fmt.Sprintf("builtin: %v", err))
		}
		if err := t.Params.Check(); err != nil {
			panic(fmt.Sprintf("builtin %s: %v", t.Name, err))
		}
		tools[t.Name] = &t
	}
}

// Get returns a built-in tool by name.
func Get(name string) (*Tool, bool) {
	t, ok := tools[name]
	return t, ok
}

// Tags are the tags every built-in tool has, for a token's tool tags:
// they are read-only file tools.
func Tags() []string { return []string{spec.TagBuiltin, "files"} }

// Names lists the built-in tools, sorted.
func Names() []string {
	n := make([]string, 0, len(tools))
	for k := range tools {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Tools the gateway answers itself, without a runner.
const (
	// ListTargets lists the connections a token reaches. Every token has
	// it.
	ListTargets = "list_targets"
	// ReadOutput reads a call's kept output (output too big to return
	// inline). It is listed for tokens that can run scripts or RunCommand,
	// and reads only the calling token's own output.
	ReadOutput = "read_output"
	// RunCommand runs a command on a connection. It is listed only for
	// tokens with Shell, on connections that allow shells.
	RunCommand = "run_command"
)

// Tools for databases, which the gateway answers too. They are listed for
// tokens with database grants, by what those allow.
const (
	DBList     = "db_list"
	DBInspect  = "db_inspect"
	DBTransfer = "db_transfer"
	DBBackup   = "db_backup"
	DBBackups  = "db_backups"
	DBRestore  = "db_restore"
	DBCreate   = "db_create"
	DBDrop     = "db_drop"
	DBJob      = "db_job"
)

// gatewayTools are the names of the tools the gateway answers itself.
var gatewayTools = []string{ListTargets, ReadOutput, RunCommand,
	DBList, DBInspect, DBTransfer, DBBackup, DBBackups, DBRestore, DBCreate, DBDrop, DBJob}

// TagsMeta is the key in an MCP tool's _meta that carries the tool's
// tags, so an agent (and airlock tool list) can filter as a token does.
const TagsMeta = "airlock/tags"

// Reserved reports whether a script may not use the name.
func Reserved(name string) bool {
	_, ok := tools[name]
	return ok || slices.Contains(gatewayTools, name)
}

// AllTags maps each built-in tool to its tags.
func AllTags() map[string][]string {
	out := make(map[string][]string, len(tools))
	for n := range tools {
		out[n] = Tags()
	}
	return out
}
