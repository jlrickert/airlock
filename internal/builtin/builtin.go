// Package builtin describes the tools built into airlock: the ones the
// gateway answers itself.
package builtin

// Tools the gateway answers itself, without a runner.
const (
	// ListTargets lists the connections a token reaches. Every token has
	// it.
	ListTargets = "list_targets"
)

// TagsMeta is the key in an MCP tool's _meta that carries the tool's
// tags, so an agent (and airlock tool list) can filter as a token does.
const TagsMeta = "airlock/tags"

// Reserved reports whether a script may not use the name.
func Reserved(name string) bool {
	return name == ListTargets
}
