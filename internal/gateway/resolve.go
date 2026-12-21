package gateway

import (
	"sort"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/store"
)

// ToolsFor lists what the token's scope resolves to now, sorted by name.
// run_command is included when the token may run it anywhere.
func ToolsFor(st *store.Store, tok store.Token) ([]store.ToolInfo, error) {
	cat, err := buildCatalog(st, tok)
	if err != nil {
		return nil, err
	}
	out := make([]store.ToolInfo, 0, len(cat.tools)+1)
	for _, e := range cat.tools {
		out = append(out, store.ToolInfo{Name: e.name, Description: e.def.Description, Builtin: e.builtin, Writes: e.def.Writes,
			Tags: e.tags, Reason: tok.ToolReason(e.name, e.tags), Targets: e.targets})
	}
	if len(cat.shell) > 0 {
		out = append(out, store.ToolInfo{Name: builtin.RunCommand, Description: "Run a shell command on the target.",
			Writes: true, Reason: "shell", Targets: cat.shell})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ToolsFor lists what the token's scope resolves to now; see ToolsFor.
func (g *Gateway) ToolsFor(tok store.Token) ([]store.ToolInfo, error) {
	return ToolsFor(g.cfg.Store, tok)
}
