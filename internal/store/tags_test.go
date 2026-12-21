package store

import (
	"errors"
	"testing"

	"github.com/jlrickert/airlock/internal/builtin"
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
		"automatic builtin": {"builtin"},
		"automatic writes":  {"writes"},
		"automatic type":    {"python"},
		"upper case":        {"Ops"},
		"space":             {"a b"},
		"key=value":         {"env=dev"},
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

func TestTokenAllowDeny(t *testing.T) {
	web1 := &Connection{Name: "web-1", Tags: []string{"dev", "web"}}
	pw := &Connection{Name: "web-1-pw", Tags: []string{"dev", "password"}}
	db := &Connection{Name: "db-1", Tags: []string{"db", "prod"}}
	for _, tc := range []struct {
		name string
		tok  Token
		want map[*Connection]string
	}{
		{"nothing", Token{}, map[*Connection]string{web1: "", pw: "", db: ""}},
		{"all", Token{Connections: Scope{All: true}}, map[*Connection]string{web1: "all", pw: "all", db: "all"}},
		{"all, deny tag", Token{Connections: Scope{All: true, DenyTags: []string{"password"}}},
			map[*Connection]string{web1: "all", pw: "denied:tag:password", db: "all"}},
		{"name", Token{Connections: Scope{Names: []string{"db-1"}}}, map[*Connection]string{web1: "", pw: "", db: "name"}},
		{"any tag", Token{Connections: Scope{Tags: []string{"web", "db"}}}, map[*Connection]string{web1: "tag:web", pw: "", db: "tag:db"}},
		{"deny name beats name", Token{Connections: Scope{Names: []string{"db-1"}, DenyNames: []string{"db-1"}}},
			map[*Connection]string{db: "denied:name"}},
		{"deny tag beats name", Token{Connections: Scope{Names: []string{"db-1"}, DenyTags: []string{"prod"}}},
			map[*Connection]string{db: "denied:tag:prod"}},
		{"deny tag beats tag", Token{Connections: Scope{Tags: []string{"dev"}, DenyTags: []string{"web"}}},
			map[*Connection]string{web1: "denied:tag:web", pw: "tag:dev", db: ""}},
	} {
		for c, want := range tc.want {
			if got := tc.tok.ConnectionReason(c); got != want {
				t.Errorf("%s: %s: reason %q, want %q", tc.name, c.Name, got, want)
			}
			if got := tc.tok.AllowsConnection(c); got != Allowed(want) {
				t.Errorf("%s: %s: allows %v", tc.name, c.Name, got)
			}
		}
	}
}

func TestAllowsTool(t *testing.T) {
	writer := def(t, "restart_app")
	writer.Writes, writer.Tags = true, []string{"ops"}
	reader := def(t, "uptime")
	reader.Tags = []string{"ops"}
	bt := builtin.Tags()
	for _, tc := range []struct {
		name                    string
		tok                     Token
		writer, reader, builtin bool
	}{
		{"nothing", Token{}, false, false, false},
		{"all", Token{Tools: Scope{All: true}}, true, true, true},
		{"all, deny writes", Token{Tools: Scope{All: true, DenyTags: []string{"writes"}}}, false, true, true},
		{"tag ops", Token{Tools: Scope{Tags: []string{"ops"}}}, true, true, false},
		{"tag builtin", Token{Tools: Scope{Tags: []string{"builtin"}}}, false, false, true},
		{"name, denied by name", Token{Tools: Scope{Names: []string{"uptime"}, DenyNames: []string{"uptime"}}}, false, false, false},
		{"name, denied by tag", Token{Tools: Scope{Names: []string{"restart_app"}, DenyTags: []string{"writes"}}}, false, false, false},
	} {
		if got := tc.tok.AllowsTool("restart_app", writer.ToolTags()); got != tc.writer {
			t.Errorf("%s: writer %v", tc.name, got)
		}
		if got := tc.tok.AllowsTool("uptime", reader.ToolTags()); got != tc.reader {
			t.Errorf("%s: reader %v", tc.name, got)
		}
		if got := tc.tok.AllowsTool("read_file", bt); got != tc.builtin {
			t.Errorf("%s: builtin %v", tc.name, got)
		}
		if !tc.tok.AllowsTool(builtin.ListTargets, nil) {
			t.Errorf("%s: list_targets refused", tc.name)
		}
	}
}

func TestTokenTagsChecked(t *testing.T) {
	s := open(t)
	for name, tok := range map[string]Token{
		"bad tag":      {Name: "a", Kind: TokenAgent, Connections: Scope{Tags: []string{"Bad"}}},
		"bad deny tag": {Name: "b", Kind: TokenAgent, Tools: Scope{DenyTags: []string{"a b"}}},
		"bad deny":     {Name: "c", Kind: TokenAgent, Connections: Scope{DenyNames: []string{"Web"}}},
		"owner scoped": {Name: "d", Kind: TokenOwner, Connections: Scope{DenyTags: []string{"prod"}}},
		"owner all":    {Name: "e", Kind: TokenOwner, Connections: Scope{All: true}},
	} {
		if _, _, err := s.CreateToken(tok); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: err = %v, want invalid", name, err)
		}
	}
	tok, _, err := s.CreateToken(Token{Name: "ok", Kind: TokenAgent, Connections: Scope{Tags: []string{"web", " dev", "web"}}})
	if err != nil || len(tok.Connections.Tags) != 2 || tok.Connections.Tags[0] != "dev" {
		t.Fatalf("tags not normalized: %+v %v", tok.Connections.Tags, err)
	}
}
