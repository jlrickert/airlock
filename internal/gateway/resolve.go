package gateway

import (
	"sort"

	"github.com/jlrickert/airlock/internal/store"
)

// ToolsFor lists what the token's scope resolves to now, sorted by name.
func ToolsFor(st *store.Store, tok store.Token) ([]store.ToolInfo, error) {
	cat, err := buildCatalog(st, tok)
	if err != nil {
		return nil, err
	}
	out := make([]store.ToolInfo, 0, len(cat.tools))
	for _, e := range cat.tools {
		out = append(out, store.ToolInfo{Name: e.name, Description: e.def.Description, Builtin: e.builtin, Writes: e.def.Writes,
			Tags: e.tags, Reason: tok.ToolReason(e.name, e.tags), Targets: e.targets})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// ToolsFor lists what the token's scope resolves to now; see ToolsFor.
func (g *Gateway) ToolsFor(tok store.Token) ([]store.ToolInfo, error) {
	return ToolsFor(g.cfg.Store, tok)
}
