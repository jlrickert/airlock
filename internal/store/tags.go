package store

import (
	"maps"
	"slices"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
)

// TagUse is one tag and what carries it, so tags can be picked from what
// exists rather than remembered.
type TagUse struct {
	Tag         string   `json:"tag"`
	Connections []string `json:"connections"`
	Tools       []string `json:"tools"`
	// Auto marks a tag airlock sets itself (see spec.AutoTag).
	Auto bool `json:"auto,omitempty"`
}

// TagIndex lists every tag in use on connections and tools, sorted.
// Tools are the built-in tools and the current scripts that are not
// stream scripts.
func (s *Store) TagIndex() ([]TagUse, error) {
	conns, err := s.ListConnections()
	if err != nil {
		return nil, err
	}
	scripts, err := s.CurrentScripts()
	if err != nil {
		return nil, err
	}
	idx := map[string]*TagUse{}
	use := func(tag string) *TagUse {
		if idx[tag] == nil {
			idx[tag] = &TagUse{Tag: tag, Connections: []string{}, Tools: []string{}, Auto: spec.AutoTag(tag)}
		}
		return idx[tag]
	}
	for _, c := range conns {
		for _, t := range c.Tags {
			u := use(t)
			u.Connections = append(u.Connections, c.Name)
		}
	}
	tools := map[string][]string{}
	maps.Copy(tools, builtin.AllTags())
	for name, v := range scripts {
		if !v.Definition.Stream {
			tools[name] = v.Definition.ToolTags()
		}
	}
	for _, name := range slices.Sorted(maps.Keys(tools)) {
		for _, t := range tools[name] {
			u := use(t)
			u.Tools = append(u.Tools, name)
		}
	}
	out := make([]TagUse, 0, len(idx))
	for _, t := range slices.Sorted(maps.Keys(idx)) {
		slices.Sort(idx[t].Connections)
		out = append(out, *idx[t])
	}
	return out, nil
}
