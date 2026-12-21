package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestEditServices(t *testing.T) {
	cur := map[string]store.Service{"sql": {Port: 5432, Description: "PostgreSQL"}, "old": {Port: 1}}
	got, err := editServices(cur, serviceEdits{
		set:    []string{"sql=port:5433", "pg=socket:/run/pg.sock", "dump=script:db_dump"},
		params: []string{"dump.db=app", "dump.jobs=4"},
		descs:  []string{"dump=Dump of the app database"},
		unset:  []string{"old"}})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	want := `{"dump":{"description":"Dump of the app database","script":"db_dump","params":{"db":"app","jobs":4}},` +
		`"pg":{"socket":"/run/pg.sock"},"sql":{"description":"PostgreSQL","port":5433}}`
	if string(b) != want {
		t.Fatalf("services =\n%s\nwant\n%s", b, want)
	}
	if lines := serviceLines(got); len(lines) != 3 || lines[0] != `dump = script db_dump db="app" jobs=4  (Dump of the app database)` || lines[2] != "sql = port 5433  (PostgreSQL)" {
		t.Fatalf("lines = %q", lines)
	}
	// Setting a script service again keeps its params; changing the script drops them.
	again, _ := editServices(got, serviceEdits{set: []string{"dump=script:db_dump"}})
	if len(again["dump"].Params) != 2 {
		t.Fatalf("params lost: %+v", again["dump"])
	}
	other, _ := editServices(got, serviceEdits{set: []string{"dump=script:other"}})
	if len(other["dump"].Params) != 0 {
		t.Fatalf("params kept for another script: %+v", other["dump"])
	}
	for _, bad := range []serviceEdits{
		{set: []string{"sql"}}, {set: []string{"sql=5432"}}, {set: []string{"sql=tcp:5432"}}, {set: []string{"sql=port:x"}},
		{params: []string{"sql.db=app"}}, {params: []string{"nodot=app"}}, {descs: []string{"nosuch=text"}}, {unset: []string{"nosuch"}},
		{idle: []string{"nosuch=2h"}}, {idle: []string{"sql=soon"}}, {max: []string{"sql=-1h"}}, {max: []string{"sql"}},
	} {
		if _, err := editServices(cur, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if out, _ := editServices(map[string]store.Service{"old": {Port: 1}}, serviceEdits{unset: []string{"old"}}); out != nil {
		t.Fatalf("empty services = %+v, want nil", out)
	}

	// Limits: set, kept when the service is set again, cleared with 0.
	lim, err := editServices(cur, serviceEdits{idle: []string{"sql=2h"}, max: []string{"sql=48h"}})
	if err != nil {
		t.Fatal(err)
	}
	if l := serviceLines(lim); l[1] != "sql = port 5432 idle_timeout=2h max_duration=48h  (PostgreSQL)" {
		t.Fatalf("lines = %q", l)
	}
	lim, _ = editServices(lim, serviceEdits{set: []string{"sql=port:5433"}})
	if s := lim["sql"]; time.Duration(s.IdleTimeout) != 2*time.Hour || time.Duration(s.MaxDuration) != 48*time.Hour {
		t.Fatalf("limits lost on set: %+v", s)
	}
	lim, _ = editServices(lim, serviceEdits{idle: []string{"sql=0"}})
	if s := lim["sql"]; s.IdleTimeout != 0 || time.Duration(s.MaxDuration) != 48*time.Hour {
		t.Fatalf("idle_timeout=0: %+v", s)
	}
}

func TestTunnelService(t *testing.T) {
	h := newHarness(t)
	svc, port := tunnelServer(t, h, nil)
	h.ok(fmt.Sprintf("connection update web-1 --set-service sql=port:%d --set-service mail=port:25 --service-description sql=PostgreSQL --remove-tunnel-port %d", port, port), "")
	if show := h.ok("connection show web-1", ""); !strings.Contains(show, fmt.Sprintf("sql = port %d  (PostgreSQL)", port)) {
		t.Fatalf("connection show:\n%s", show)
	}
	h.ok("connection update web-1 --service-idle-timeout sql=3h --service-max-duration sql=72h", "")
	if show := h.ok("connection show web-1", ""); !strings.Contains(show, fmt.Sprintf("sql = port %d idle_timeout=3h max_duration=72h  (PostgreSQL)", port)) {
		t.Fatalf("connection show with limits:\n%s", show)
	}
	h.fails("connection update web-1 --service-max-duration sql=200h", "", ExitError, "between 0")

	// As the owner: a grant for the service, dropped on exit.
	if out := h.ok("tunnel open web-1 --service sql --stdio", "select 1;"); out != "select 1;|9" {
		t.Fatalf("service tunnel returned %q", out)
	}
	if g := svc.Grants.List(); len(g) != 0 {
		t.Fatalf("grant left behind: %+v", g)
	}
	h.fails("tunnel open web-1 --service nosuch --stdio", "", ExitError, `no service "nosuch"`)
	h.fails("tunnel open web-1 --service sql --port 1 --stdio", "", ExitUsage, "exclusive")
	h.fails("tunnel open web-1 --stdio", "", ExitUsage, "--service NAME")
	h.fails("tunnel open web-1 --service Bad_Name! --stdio", "", ExitUsage, "not a service name")
	if out := h.ok("target list", ""); !strings.Contains(out, "SERVICES") || !strings.Contains(out, "mail sql") {
		t.Fatalf("target list:\n%s", out)
	}

	// As a saved agent token: it must list the service.
	out := h.ok("token create agent --connection web-1 --service sql --json", "")
	var created wire.TokenCreated
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(created.Token.Services) != "[sql]" {
		t.Fatalf("token services = %v", created.Token.Services)
	}
	h.ok("token save ci --token-stdin --server "+h.url, created.Secret+"\n")
	if out := h.ok("tunnel open web-1 --service sql --stdio --token-name ci", "ping"); out != "ping|4" {
		t.Fatalf("saved token tunnel returned %q", out)
	}
	// A port service opens by its number too, for clients that only know ports.
	if out := h.ok(fmt.Sprintf("tunnel open web-1 --port %d --stdio --token-name ci", port), "ping"); out != "ping|4" {
		t.Fatalf("port of the service returned %q", out)
	}
	h.fails("tunnel open web-1 --service mail --stdio --token-name ci", "", ExitError, "may not open that tunnel")
	if show := h.ok("token show agent", ""); !strings.Contains(show, "services:    sql") {
		t.Fatalf("token show:\n%s", show)
	}
	h.ok("token update agent --remove-service sql --add-service mail", "")
	h.fails("tunnel open web-1 --service sql --stdio --token-name ci", "", ExitError, "may not open that tunnel")

	h.ok("connection update web-1 --unset-service sql --unset-service mail", "")
	if show := h.ok("connection show web-1", ""); !strings.Contains(show, "services:     -") {
		t.Fatalf("connection show after unset:\n%s", show)
	}
	if got, _ := h.complete("tunnel", "open", "web-1", "--service", ""); len(got) != 0 {
		t.Fatalf("completion after unset: %v", got)
	}
}
