package web

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

func TestServicesText(t *testing.T) {
	text := "dump_app = script db_dump db=app jobs=4 tag=\"7\" max_duration=72h # Dump of the app database\n" +
		"pg = socket /run/postgresql/.s.PGSQL.5432\n" +
		"sql = port 5432 idle_timeout=3h max_duration=1h30m # PostgreSQL\n"
	got, err := parseServices("\r\n" + strings.ReplaceAll(text, "\n", "\r\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := got["dump_app"]
	if len(got) != 3 || got["sql"].Port != 5432 || got["sql"].Description != "PostgreSQL" || got["pg"].Socket != "/run/postgresql/.s.PGSQL.5432" ||
		d.Script != "db_dump" || string(d.Params["db"]) != `"app"` || string(d.Params["jobs"]) != "4" || string(d.Params["tag"]) != `"7"` ||
		len(d.Params) != 3 || d.MaxDuration != spec.Duration(72*time.Hour) || d.IdleTimeout != 0 ||
		got["sql"].IdleTimeout != spec.Duration(3*time.Hour) || got["sql"].MaxDuration != spec.Duration(90*time.Minute) {
		t.Fatalf("parsed %+v", got)
	}
	if back := formatServices(got); back != text {
		t.Fatalf("round trip:\n%s\nwant\n%s", back, text)
	}
	if got, err := parseServices(" \n"); got != nil || err != nil {
		t.Fatalf("empty = %v %v", got, err)
	}
	for _, bad := range []string{"sql", "sql = 5432", "sql = port", "sql = port x", "sql = port 1 2", "pg = socket /a b", "d = script s nokey",
		"x = ftp 21", "sql = port 1\nsql = port 2", "sql = port 1 idle_timeout=soon", "sql = port 1 max_duration=-1h", "sql = idle_timeout=1h"} {
		if _, err := parseServices(bad); err == nil || !strings.HasPrefix(err.Error(), "Services") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestServiceForms(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	d, _, _ := spec.Starter("db_dump", "shell")
	if err := json.Unmarshal([]byte(`{"stream":true,"params":{"type":"object","additionalProperties":false,"required":["db"],
		"properties":{"db":{"type":"string","enum":["app","copy"]}}},"args":["{db}"]}`), &d); err != nil {
		t.Fatal(err)
	}
	d.Examples, d.Output = nil, nil
	if _, err := rm.st.SaveScript(d, []byte("cat\n"), store.ScriptEdit{}); err != nil {
		t.Fatal(err)
	}
	rm.login(testPassword)

	// A stream script is marked, cannot be run from the GUI, and is not a tool.
	expect(t, rm.do(req{method: "GET", path: "/scripts"}), 200, `<span class="state">stream</span>`)
	for _, p := range []string{"/scripts/db_dump", "/scripts/db_dump/access", "/tokens/new"} {
		body := rm.do(req{method: "GET", path: p}).Body.String()
		if strings.Contains(body, `/run/db_dump`) || strings.Contains(body, `value="db_dump"`) {
			t.Errorf("%s offers the stream script as a tool", p)
		}
	}

	conn := func(services string) url.Values {
		return url.Values{"host": {"web-1.example.com"}, "port": {"22"}, "user": {"deploy"}, "credential": {"key"},
			"runner_mode": {"kept"}, "roots": {"logs=/var/log"}, "services": {services}}
	}
	expect(t, rm.post("/connections/web-1", conn("sql = tcp 5432")), 422, "Services, line 1")
	expect(t, rm.post("/connections/web-1", conn("dump = script uptime")), 422, "stream")
	expect(t, rm.post("/connections/web-1", conn("dump = script db_dump db=other")), 422, "db")
	expect(t, rm.post("/connections/web-1", conn("sql = port 5432 idle_timeout=200h")), 422, "between 0")
	text := "dump_app = script db_dump db=app # App dump\nsql = port 5432 idle_timeout=3h max_duration=72h # PostgreSQL\n"
	seeOther(t, rm.post("/connections/web-1", conn(text)), "/connections/web-1/settings?notice=connection-saved")
	c, _ := rm.st.GetConnection("web-1")
	if len(c.Services) != 2 || c.Services["sql"].Port != 5432 || c.Services["sql"].IdleTimeout != spec.Duration(3*time.Hour) || c.Services["dump_app"].Script != "db_dump" {
		t.Fatalf("services %+v", c.Services)
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200, esc(text))
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, "<code>dump_app</code> <small>script</small> <code>db_dump</code>",
		"<code>sql</code> <small>port</small> <code>127.0.0.1:5432</code> <small>idle_timeout=3h max_duration=72h</small>", "<small>PostgreSQL</small>")
	expect(t, rm.do(req{method: "GET", path: "/connections?tunnels=1"}), 200, "/connections/web-1")
	// The script behind a service stays.
	expect(t, rm.post("/scripts/db_dump/delete", nil), 409, "web-1")

	// Tokens list service names.
	tok := url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"30d"}, "services": {"Bad!"}}
	expect(t, rm.post("/tokens", tok), 422, "service")
	tok.Set("services", "sql, dump_app")
	expect(t, rm.post("/tokens", tok), 201, "Copy it now")
	got, _ := rm.st.GetToken("agent")
	if strings.Join(got.Services, " ") != "dump_app sql" || !got.AllowsService(&c, "sql") {
		t.Fatalf("token services %v", got.Services)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/settings"}), 200, `value="dump_app sql"`)
	seeOther(t, rm.post("/tokens/agent", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"keep"}, "services": {"sql"}}),
		"/tokens/agent/settings?notice=token-saved")
	if got, _ = rm.st.GetToken("agent"); strings.Join(got.Services, " ") != "sql" {
		t.Fatalf("after update %v", got.Services)
	}
	for _, p := range []string{"/connections/web-1", "/connections/web-1/settings", "/tokens/agent", "/tokens/agent/settings", "/tokens/agent/tools", "/tokens/agent/activity", "/scripts"} {
		checkNoInline(t, p, rm.do(req{method: "GET", path: p}).Body.String())
	}
}
