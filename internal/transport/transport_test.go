package transport

import (
	"encoding/json"
	"testing"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

func TestScriptRequest(t *testing.T) {
	conn := store.Connection{
		Name:         "web-1",
		Interpreters: map[string]string{"shell": "/usr/local/bin/sh"},
		Vars:         map[string]string{"SITE": "example"},
	}
	params := map[string]json.RawMessage{"v": json.RawMessage(`"a"`)}
	def := spec.Definition{Name: "echo", Type: "shell"}
	req, err := ScriptRequest(conn, def, []byte("echo hi\n"), params)
	if err != nil {
		t.Fatal(err)
	}
	if req.Op != protocol.OpRun || req.Interpreter[0] != "/usr/local/bin/sh" || string(req.Script) != "echo hi\n" ||
		req.Vars["SITE"] != "example" || string(req.Params["v"]) != `"a"` {
		t.Fatalf("request = %+v", req)
	}
	// The script's definition goes as saved, without defaults filled in.
	if req.Tool.Name != "echo" || req.Tool.Timeout != 0 {
		t.Fatalf("tool = %+v", req.Tool)
	}

	def.Stream = true
	if req, err = ScriptRequest(conn, def, []byte("cat"), nil); err != nil || req.Op != protocol.OpStream {
		t.Fatalf("stream request = %+v, %v", req, err)
	}
	def.Type = "perl6"
	if _, err := ScriptRequest(conn, def, []byte("x"), nil); err == nil {
		t.Fatal("a type without an interpreter was accepted")
	}
}

func TestDest(t *testing.T) {
	if got := (Dest{Port: 5432}).String(); got != "port 5432" {
		t.Errorf("port: %q", got)
	}
	if got := (Dest{Socket: "/run/app.sock"}).String(); got != "socket /run/app.sock" {
		t.Errorf("socket: %q", got)
	}
}

func TestDestAddr(t *testing.T) {
	for _, c := range []struct {
		to       Dest
		addr     string
		onServer bool
		text     string
	}{
		{Dest{Port: 5432}, "127.0.0.1:5432", true, "port 5432"},
		{Dest{Host: "127.0.0.1", Port: 5432}, "127.0.0.1:5432", true, "127.0.0.1:5432"},
		{Dest{Host: "::1", Port: 5432}, "[::1]:5432", true, "[::1]:5432"},
		{Dest{Host: "db.internal", Port: 5432}, "db.internal:5432", false, "db.internal:5432"},
		{Dest{Socket: "/run/pg"}, "/run/pg", true, "socket /run/pg"},
	} {
		if _, addr := c.to.Addr(); addr != c.addr || c.to.OnServer() != c.onServer || c.to.String() != c.text {
			t.Errorf("%+v: %s %v %s", c.to, addr, c.to.OnServer(), c.to)
		}
	}
}
