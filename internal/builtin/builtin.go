// Package builtin describes the read-only filesystem tools built into the
// runner. Their parameters are checked with the same schema rules as
// scripts. Paths are always relative to a named root that the connection
// defines; an agent never sees where a root is.
package builtin

import (
	"encoding/json"
	"fmt"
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

const rootParam = `"root": {"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,31}$", "maxLength": 32,
  "description": "Name of one of the target's roots (see list_targets)."}`

const pathParam = `"path": {"type": "string", "pattern": "^[^\\x00]*$", "maxLength": 4096, "x-allowLeadingDash": true,
  "description": "Path relative to the root. Empty or \".\" means the root itself."}`

var defs = []string{
	`{"name": "list_dir", "description": "List the entries of a directory under a root.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `,
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 500, "description": "Most entries to return."}}},
	  "output": {"format": "json", "description": "{\"entries\": [{\"name\", \"type\", \"size\", \"mode\", \"mtime\"}], \"truncated\"}"}}`,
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
	`{"name": "find", "description": "Find files and directories under a root by name pattern. Symbolic links are listed but not followed.",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root"], "properties": {` + rootParam + `,` + pathParam + `,
	    "name": {"type": "string", "pattern": "^[^/\\x00]+$", "maxLength": 255, "x-allowLeadingDash": true, "description": "Glob for the base name, such as *.log."},
	    "type": {"type": "string", "enum": ["file", "dir", "symlink", "any"], "default": "any"},
	    "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "default": 6},
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200}}},
	  "output": {"format": "lines", "description": "Matching paths relative to the root, one per line."}}`,
	`{"name": "grep", "description": "Search text files under a root for a regular expression (RE2 syntax).",
	  "params": {"type": "object", "additionalProperties": false, "required": ["root", "pattern"], "properties": {` + rootParam + `,` + pathParam + `,
	    "pattern": {"type": "string", "pattern": "(?s)^.+$", "maxLength": 1024, "x-allowLeadingDash": true, "description": "RE2 regular expression."},
	    "ignore_case": {"type": "boolean", "default": false},
	    "name": {"type": "string", "pattern": "^[^/\\x00]+$", "maxLength": 255, "x-allowLeadingDash": true, "description": "Only files whose base name matches this glob."},
	    "max_depth": {"type": "integer", "minimum": 1, "maximum": 16, "default": 6},
	    "limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 200, "description": "Most matching lines."}}},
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

// Names lists the built-in tools, sorted.
func Names() []string {
	n := make([]string, 0, len(tools))
	for k := range tools {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

// Reserved reports whether a script may not use the name.
func Reserved(name string) bool {
	_, ok := tools[name]
	return ok || name == "list_targets"
}
