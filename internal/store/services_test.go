package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func streamDef(name string) string {
	return `{"name":"` + name + `","type":"shell","description":"d","stream":true,
		"params":{"type":"object","additionalProperties":false,"required":["db"],
			"properties":{"db":{"type":"string","enum":["app","copy"]}}},
		"args":["{db}"]}`
}

func saveStream(t *testing.T, s *Store, name string) {
	t.Helper()
	d := def(t, name)
	if err := json.Unmarshal([]byte(streamDef(name)), &d); err != nil {
		t.Fatal(err)
	}
	must[ScriptVersion](t)(s.SaveScript(d, []byte("cat"), ScriptEdit{}))
}

func TestConnectionServices(t *testing.T) {
	s := open(t)
	fixture(t, s)
	saveStream(t, s, "db_dump")
	app := map[string]json.RawMessage{"db": json.RawMessage(`"app"`)}

	set := func(svcs map[string]Service) error {
		_, err := s.UpdateConnection("web-1", func(c *Connection) error { c.Services = svcs; return nil })
		return err
	}
	if err := set(map[string]Service{
		"sql":      {Port: 5432, Description: "PostgreSQL"},
		"pg":       {Socket: "/run/postgresql/.s.PGSQL.5432"},
		"dump_app": {Script: "db_dump", Params: app},
	}); err != nil {
		t.Fatal(err)
	}
	c := must[Connection](t)(s.GetConnection("web-1"))
	if c.Services["sql"].Kind() != ServicePort || c.Services["pg"].Kind() != ServiceSocket || c.Services["dump_app"].Kind() != ServiceScript {
		t.Fatalf("kinds: %+v", c.Services)
	}
	if !c.HasTunnels() || !c.AllowsLoopbackPort(5432) || c.AllowsLoopbackPort(22) || c.PortService(5432) != "sql" {
		t.Fatalf("port lookups wrong: %+v", c)
	}

	for name, bad := range map[string]map[string]Service{
		"two exits":      {"x": {Port: 1, Socket: "/a"}},
		"no exit":        {"x": {}},
		"bad name":       {"Sql": {Port: 1}},
		"localhost":      {"localhost": {Port: 1}},
		"port range":     {"x": {Port: 70000}},
		"relative":       {"x": {Socket: "run/x.sock"}},
		"unclean":        {"x": {Socket: "/run/../x.sock"}},
		"params on port": {"x": {Port: 1, Params: app}},
		"not a stream":   {"x": {Script: "uptime"}},
		"missing script": {"x": {Script: "nope", Params: app}},
		"missing param":  {"x": {Script: "db_dump"}},
		"bad param":      {"x": {Script: "db_dump", Params: map[string]json.RawMessage{"db": json.RawMessage(`"prod"`)}}},
		"two lines":      {"x": {Port: 1, Description: "a\nb"}},
	} {
		if err := set(bad); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: err = %v, want a refusal", name, err)
		}
	}

	// A script behind a service stays a stream that takes the service's params.
	plain := def(t, "db_dump")
	if _, err := s.SaveScript(plain, []byte("cat"), ScriptEdit{Mode: SaveUpdate}); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "web-1/dump_app") {
		t.Fatalf("script behind a service made a tool: %v", err)
	}
	if err := s.DeleteScript("db_dump"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete of a script behind a service: %v", err)
	}
	v, err := s.StreamScript(c.Services["dump_app"])
	if err != nil || !v.Definition.Stream || string(v.Body) != "cat" {
		t.Fatalf("StreamScript = %+v, %v", v.Definition, err)
	}
	if err := set(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteScript("db_dump"); err != nil {
		t.Fatalf("delete once no service uses it: %v", err)
	}
}

func TestTokenServices(t *testing.T) {
	s := open(t)
	fixture(t, s)
	c := must[Connection](t)(s.UpdateConnection("web-1", func(c *Connection) error {
		c.TunnelPorts = []int{8080}
		c.Services = map[string]Service{"sql": {Port: 5432}, "pg": {Socket: "/run/pg.sock"}}
		return nil
	}))
	tok, _, err := s.CreateToken(Token{Name: "a", Kind: TokenAgent, Connections: Scope{Names: []string{"web-1"}}, Services: []string{"sql", "sql", "mail"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(tok.Services) != 2 {
		t.Fatalf("services not normalised: %v", tok.Services)
	}
	if !tok.AllowsService(&c, "sql") || tok.AllowsService(&c, "pg") || tok.AllowsService(&c, "mail") {
		t.Fatal("AllowsService wrong")
	}
	// A port service opens its port by number too; a bare tunnel port needs tunnel_ports.
	if !tok.AllowsPort(&c, 5432) || tok.AllowsPort(&c, 8080) || tok.AllowsTunnel(&c, 5432) {
		t.Fatal("AllowsPort wrong")
	}
	other := c
	other.Name = "web-9"
	if tok.AllowsService(&other, "sql") {
		t.Fatal("service allowed on a connection out of scope")
	}
	if _, _, err := s.CreateToken(Token{Name: "b", Kind: TokenAgent, Services: []string{"Bad Name"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad service name: %v", err)
	}
	if _, _, err := s.CreateToken(Token{Name: "o", Kind: TokenOwner, Services: []string{"sql"}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("owner token with services: %v", err)
	}
}
