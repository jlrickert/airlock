package store

import (
	"errors"
	"testing"
)

func TestScriptTags(t *testing.T) {
	s := open(t)
	d := def(t, "uptime")
	d.Tags = []string{"ops", "web", "ops"}
	v := must[ScriptVersion](t)(s.SaveScript(d, []byte("uptime"), ScriptEdit{Mode: SaveCreate}))
	if got := v.Definition.ToolTags(); len(got) != 4 || got[0] != "ops" || got[1] != "script" || got[2] != "shell" || got[3] != "web" {
		t.Fatalf("tool tags: %v", got)
	}
	// A tag change is a new version.
	d.Tags = []string{"db"}
	if v2 := must[ScriptVersion](t)(s.SaveScript(d, []byte("uptime"), ScriptEdit{Mode: SaveUpdate})); v2.Version != 2 {
		t.Fatalf("tag change did not make a version: %d", v2.Version)
	}
	for name, tags := range map[string][]string{
		"automatic writes": {"writes"},
		"automatic type":   {"python"},
		"upper case":       {"Ops"},
		"space":            {"a b"},
		"key=value":        {"env=dev"},
	} {
		d.Tags = tags
		if _, err := s.SaveScript(d, []byte("uptime"), ScriptEdit{Mode: SaveUpdate}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want invalid", name, err)
		}
	}
}

func TestConnectionTags(t *testing.T) {
	c := Connection{Name: "web-1", Tags: []string{"web", "dev"}}
	if !c.HasAnyTag(nil) || !c.HasAnyTag([]string{"prod", "dev"}) || c.HasAnyTag([]string{"prod"}) {
		t.Fatal("HasAnyTag")
	}
}
