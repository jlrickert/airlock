package web

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/testcert"
	"github.com/jlrickert/airlock/internal/wire"
)

// setupDatabases is a gateway with databases, whose servers cannot be
// reached, and the connections web-1 and web-2.
func setupDatabases(t *testing.T) *remote {
	t.Helper()
	rm := setupRemote(t, true)
	o := rm.srv.cfg.Owner
	reg := live.New(live.Config{Store: rm.st})
	dbs, err := database.New(database.Config{Store: rm.st, Vault: o.Vault, Transport: rm.tr, Access: access.New(rm.st, nil),
		Live: reg, Audit: o.Audit, BackupsDir: filepath.Join(t.TempDir(), "backups")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reg.Close(t.Context())
		dbs.Close()
	})
	o.Databases = dbs
	rm.srv.routes()
	rm.h = rm.srv.Handler()
	rm.credential("key")
	pk := newHostKey(t)
	rm.connection("web-1", pk)
	rm.connection("web-2", pk)
	rm.login(testPassword)
	return rm
}

func serverForm() url.Values {
	return url.Values{"name": {"test"}, "via": {"ssh"}, "connection": {"web-1"}, "engine": {"postgresql"}, "user": {"app"}, "password": {"s3cret-pw"},
		"new_tags": {"prod"}}
}

func (rm *remote) page(path string, code int, want ...string) string {
	rm.t.Helper()
	w := rm.do(req{method: "GET", path: path})
	expect(rm.t, w, code, want...)
	checkNoInline(rm.t, path, w.Body.String())
	return w.Body.String()
}

func TestDatabaseServerPages(t *testing.T) {
	rm := setupDatabases(t)
	rm.page("/databases", 200, "No database servers yet.", `href="/databases" aria-current="page"`, `href="/policies"`, `href="/jobs"`, `href="/backups"`)
	rm.page("/databases/new", 200, `name="password"`, `value="postgresql"`, `value="web-1"`)

	bad := serverForm()
	bad.Set("name", "Test")
	bad.Set("port", "seventy")
	w := rm.post("/databases", bad)
	expect(t, w, 422, "A name is lowercase letters", "A port is a number", `aria-invalid="true"`)
	if strings.Contains(w.Body.String(), "s3cret-pw") {
		t.Fatal("a refused form shows the password")
	}
	seeOther(t, rm.post("/databases", serverForm()), "/databases/test?notice=dbserver-saved")
	d, err := rm.st.GetDatabaseServer("test")
	if err != nil || d.PasswordSet.IsZero() || d.Port != 5432 || strings.Join(d.Tags, " ") != "prod" {
		t.Fatalf("saved %+v, %v", d, err)
	}
	expect(t, rm.post("/databases", serverForm()), 409, "already a database server named test")
	rm.page("/databases", 200, `href="/databases/test"`)
	// The server cannot be reached, so what it holds is not known.
	rm.page("/databases/test?notice=dbserver-saved", 200, "Database server saved.", `class="flash err"`, `id="new-database"`)
	rm.page("/databases/test/about", 200, "127.0.0.1:5432", "PostgreSQL", "No agent token may use it")
	rm.page("/databases/test/settings", 200, `action="/databases/test"`, `value="prod" checked`)
	rm.page("/databases/nope", 404)

	// Settings keep the password, and say no to nonsense.
	f := serverForm()
	f.Del("password")
	f.Set("read_only", "1")
	seeOther(t, rm.post("/databases/test", f), "/databases/test/settings?notice=dbserver-saved")
	if got, _ := rm.st.GetDatabaseServer("test"); !got.ReadOnly || got.PasswordSet != d.PasswordSet || got.ID != d.ID {
		t.Fatalf("updated %+v", got)
	}
	if body := rm.page("/databases/test", 200); strings.Contains(body, `commandfor="new-database" command="show-modal"`) {
		t.Error("a read-only server offers to make a database")
	}
	f.Set("user", "")
	expect(t, rm.post("/databases/test", f), 422, `role="alert"`, `aria-current="page">Settings`)

	expect(t, rm.post("/databases/test/password", nil), 422, "Give the password", `id="set-password" aria-labelledby="set-password-title" open`)
	seeOther(t, rm.post("/databases/test/password", url.Values{"password": {"another"}}), "/databases/test/settings?notice=database-password")
	seeOther(t, rm.post("/databases/test/password", url.Values{"remove": {"1"}}), "/databases/test/settings?notice=database-password")
	if got, _ := rm.st.GetDatabaseServer("test"); !got.PasswordSet.IsZero() {
		t.Fatal("the password is still set")
	}
	expect(t, rm.post("/databases/test/test", nil), 200, `class="flash err"`, `aria-current="page">About`)

	// A connection with database servers stays, and says why.
	expect(t, rm.post("/connections/web-1/delete", nil), 409, "has database servers (test)")

	// What decides where a password goes, and what agents are kept from,
	// needs a fresh sign-in; forgetting a server does not.
	rm.stale()
	for _, p := range []string{"/databases", "/databases/test", "/databases/test/password", "/policies", "/policies/p", "/policies/p/delete",
		"/tokens/t/databases"} {
		reauthRedirect(t, rm.post(p, serverForm()))
	}
	seeOther(t, rm.post("/databases/test/delete", nil), "/databases?notice=dbserver-deleted")
	rm.page("/databases/test", 404)
}

// A server airlockd connects to itself, by the form: what goes with a
// choice that was not made is not looked at.
func TestDirectDatabaseServerPages(t *testing.T) {
	rm := setupDatabases(t)
	_, ca := testcert.New(t, time.Now().Add(time.Hour), "db.example.com")
	checked := func(id string) string {
		name, value, _ := strings.Cut(id, "-")
		return `id="` + id + `" name="` + name + `" value="` + value + `" checked`
	}
	rm.page("/databases/new", 200, checked("engine-postgresql"), checked("via-direct"), `name="tls"`, `name="ca"`, `name="compress"`)
	rm.page("/databases/new?connection=web-1", 200, checked("via-ssh"), `value="web-1" selected`)

	f := serverForm()
	f.Set("connection", "")
	expect(t, rm.post("/databases", f), 422, "Choose the connection", checked("via-ssh"), `aria-invalid="true"`)
	f = serverForm()
	f.Set("via", "direct") // web-1 was chosen before
	expect(t, rm.post("/databases", f), 422, "Say which host", `aria-invalid="true"`)
	f.Set("host", "db.example.com")
	f.Set("ca", "nothing")
	expect(t, rm.post("/databases", f), 422, `aria-invalid="true"`, "nothing</textarea>")
	f.Set("compress", "1") // for the other engine
	// Browsers send a text area's lines with a carriage return.
	f.Set("ca", strings.ReplaceAll(ca, "\n", "\r\n"))
	seeOther(t, rm.post("/databases", f), "/databases/test?notice=dbserver-saved")
	d, err := rm.st.GetDatabaseServer("test")
	if err != nil || !d.Direct() || d.TLS != store.TLSVerify || d.CA != strings.TrimSpace(ca) || d.Compress {
		t.Fatalf("saved %+v, %v", d, err)
	}
	rm.page("/databases", 200, `data-label="Reached">directly<`)
	rm.page("/databases/test/about", 200, "db.example.com:5432")
	rm.page("/databases/test/settings", 200, "BEGIN CERTIFICATE", checked("via-direct"))
	rm.page("/databases/test", 200)

	f.Set("via", "ssh")
	f.Set("tls", "plain")
	f.Set("engine", "mariadb")
	seeOther(t, rm.post("/databases/test", f), "/databases/test/settings?notice=dbserver-saved")
	if d, _ = rm.st.GetDatabaseServer("test"); d.Connection != "web-1" || d.TLS != "" || d.CA != "" || d.PasswordSet.IsZero() || !d.Compress {
		t.Errorf("moved behind web-1: %+v", d)
	}
	rm.page("/databases/test/settings", 200, checked("via-ssh"), checked("engine-mariadb"), `name="compress" value="1" checked`)
	rm.page("/databases/test/about", 200, "SSH tunnel through", "Compression")
}

func TestDatabasePage(t *testing.T) {
	rm := setupDatabases(t)
	seeOther(t, rm.post("/databases", serverForm()), "/databases/test?notice=dbserver-saved")
	rm.page("/databases/test/database?name=shop", 200, `class="flash err"`, "No agent token may use it", `from=test%2fshop`)
	rm.page("/databases/test/database?name=a%2Fb+%22c", 200, "a/b &#34;c")
	for _, name := range []string{"", "postgres", "a%0Ab", "a%FF"} {
		rm.page("/databases/test/database?name="+name, 404)
	}
	rm.page("/databases/nope/database?name=shop", 404)

	expect(t, rm.post("/databases/test/create", nil), 422, "Give the database a name.", `aria-labelledby="new-database-title" open`)
	expect(t, rm.post("/databases/test/create", url.Values{"database": {"template1"}}), 422, "the server&#39;s own", `value="template1"`)
	expect(t, rm.post("/databases/test/create", url.Values{"database": {"jr_x"}}), 502, `aria-labelledby="new-database-title" open`)

	drop := url.Values{"database": {"shop"}, "confirm": {"shot"}}
	expect(t, rm.post("/databases/test/drop", drop), 422, "not the database&#39;s name", `aria-labelledby="drop-database-title" open`)
	drop.Set("confirm", "shop")
	expect(t, rm.post("/databases/test/drop", drop), 502, `aria-labelledby="drop-database-title" open`)
	expect(t, rm.post("/databases/test/drop", url.Values{"database": {"postgres"}, "confirm": {"postgres"}}), 404)
}

func TestPolicyPages(t *testing.T) {
	rm := setupDatabases(t)
	seeOther(t, rm.post("/databases", serverForm()), "/databases/test?notice=dbserver-saved")
	rm.page("/policies", 200, "agents are held to their tokens alone", `href="/policies" aria-current="page"`)
	rm.page("/policies/new", 200, `name="server:test"`, `name="server-tag:prod"`, ">Include<", ">Leave out<", "Find a tag or database server")

	f := url.Values{"name": {"Personal"}, "deny_tables": {"users\r\n/^log(in|out)s,?$/\r\n"}, "databases": {"shop"}, "action": {"drop"}}
	expect(t, rm.post("/policies", f), 422, "A name is lowercase letters", "Choose the database servers", ">shop</textarea>", `value="drop" checked`)
	f.Set("name", "personal")
	f.Set("server-tag:prod", "allow")
	seeOther(t, rm.post("/policies", f), "/policies?notice=policy-saved")
	expect(t, rm.post("/policies", f), 409, "already a policy named personal")
	rm.page("/policies", 200, `href="/policies/personal"`, "tag:prod", "<code>users</code>", "drop; take")
	rm.page("/policies/personal", 200, `action="/policies/personal"`, ">/^log(in|out)s,?$/\nusers</textarea>", `name="server-tag:prod" value="allow" checked`)
	rm.page("/databases/test/about", 200, `href="/policies/personal"`)
	rm.page("/databases/test/database?name=shop", 200, `href="/policies/personal"`)
	if body := rm.page("/databases/test/database?name=crm", 200); strings.Contains(body, "/policies/personal") {
		t.Error("a policy on shop shows on crm")
	}
	rm.page("/policies/nope", 404)

	f.Set("deny_tables", "/(/")
	expect(t, rm.post("/policies/personal", f), 422, `role="alert"`, ">/(/</textarea>")
	f.Set("deny_tables", "")
	f.Del("action")
	seeOther(t, rm.post("/policies/personal", f), "/policies?notice=policy-saved")
	rm.page("/policies", 200, "use them at all")
	expect(t, rm.post("/policies/nope", f), 404)
	seeOther(t, rm.post("/policies/personal/delete", nil), "/policies?notice=policy-deleted")
	rm.page("/policies/personal", 404)
}

func TestDatabasesOff(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	for _, p := range []string{"/databases", "/jobs", "/backups"} {
		expect(t, h.do(req{method: "GET", path: p}), 404)
	}
	if strings.Contains(h.do(req{method: "GET", path: "/"}).Body.String(), `href="/databases"`) {
		t.Fatal("the rail has Databases")
	}
}

func TestTokenDatabases(t *testing.T) {
	rm := setupDatabases(t)
	for _, d := range []store.DatabaseServer{
		{Name: "test", Connection: "web-1", Engine: store.EnginePostgreSQL, User: "app", Tags: []string{"prod"}},
		{Name: "dev", Connection: "web-2", Engine: store.EnginePostgreSQL, User: "app", Tags: []string{"dev"}},
	} {
		if _, err := rm.st.CreateDatabaseServer(d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := rm.st.CreateDatabasePolicy(store.DatabasePolicy{Name: "personal", Servers: store.Scope{Names: []string{"test"}},
		Databases: []string{"shop"}, DenyTables: []string{"users"}}); err != nil {
		t.Fatal(err)
	}
	// A token may be for databases only.
	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "expires": {"never"}}), 201, `href="/tokens/agent/databases"`)
	const grants = "/tokens/agent/databases"
	rm.page(grants, 200, "None: the token may use no database.", `name="server:test"`, `name="server-tag:prod"`, ">Allow<", "Find a tag or database server")
	expect(t, rm.post(grants, url.Values{"server:test": {"allow"}, "databases": {"shop"}}), 422, "Choose what the token may do", `value="allow" checked`,
		">shop</textarea>")
	expect(t, rm.post(grants, url.Values{"action": {"read"}, "tables": {"orders"}}), 422, "Choose the database servers", ">orders</textarea>")
	expect(t, rm.post(grants, url.Values{"server:dev": {"allow"}, "action": {"write"}, "tables": {"orders"}}), 422, "whole database")

	add := url.Values{"server-tag:prod": {"allow"}, "action": {"read", "backup"}, "deny_tables": {"pay_*"}}
	seeOther(t, rm.post(grants, add), grants+"?notice=database-granted")
	seeOther(t, rm.post(grants, url.Values{"server:dev": {"allow"}, "databases": {"jr_*"}, "action": {"write", "create", "drop"}}), grants+"?notice=database-granted")
	body := rm.page(grants, 200, "tag:prod", "never <span><code>pay_*</code>", `href="/databases/dev/about"`, "<code>jr_*</code>",
		"write, create, drop: jr_*", "read, backup: every database")
	rm.page("/databases/test/database?name=shop", 200, `href="/tokens/agent/databases"`, "read, backup", ">some<")
	rm.page("/databases/dev/database?name=jr_1", 200, "write, create, drop")
	if body := rm.page("/databases/dev/database?name=shop", 200); strings.Contains(body, "/tokens/agent") {
		t.Error("dev/shop lists a token granted other names")
	}

	// Saving the token's other settings keeps its grants.
	scope := url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"keep"}}
	seeOther(t, rm.post("/tokens/agent", scope), "/tokens/agent/settings?notice=token-saved")
	if tok, _ := rm.st.GetToken("agent"); len(tok.Databases) != 2 {
		t.Fatalf("saving the settings left %+v", tok.Databases)
	}
	// Its scripts may get around the policy: both pages say so.
	rm.page("/databases/test/about", 200, "possible way around", "the scripts and file tools on web-1")
	rm.page("/tokens/agent/databases", 200, "possible way around")
	// A tunnel to the server would, for certain.
	if _, err := rm.st.UpdateConnection("web-1", func(c *store.Connection) error { c.TunnelPorts = []int{5432}; return nil }); err != nil {
		t.Fatal(err)
	}
	scope.Set("tunnel_ports", "5432")
	expect(t, rm.post("/tokens/agent", scope), 422, "would get around that")

	var keys []string
	for _, m := range regexp.MustCompile(`name="grant" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
		keys = append(keys, html.UnescapeString(m[1]))
	}
	if len(keys) != 2 {
		t.Fatalf("grants to remove: %q", keys)
	}
	rm.stale() // removing only takes away
	seeOther(t, rm.post("/tokens/agent/databases/remove", url.Values{"grant": {keys[0]}}), "/tokens/agent/databases?notice=database-ungranted")
	seeOther(t, rm.post("/tokens/agent/databases/remove", url.Values{"grant": {keys[0]}}), "/tokens/agent/databases?notice=database-grant-gone")
	if tok, _ := rm.st.GetToken("agent"); len(tok.Databases) != 1 || tok.Databases[0].Databases[0] != "jr_*" {
		t.Fatalf("the wrong grant went: %+v", tok.Databases)
	}
}

func TestJobForms(t *testing.T) {
	rm := setupDatabases(t)
	seeOther(t, rm.post("/databases", serverForm()), "/databases/test?notice=dbserver-saved")
	rm.page("/jobs", 200, "None since airlockd started.", `data-poll="3000"`)
	rm.page("/jobs/new?kind=transfer&from=test/shop&to=test/", 200, "Transfer a database", `<option value="test" selected>`, `name="from_name" value="shop"`,
		`name="content"`, `list="f-from_name-suggest"`, `hx-include="#f-from_server"`)
	rm.page("/jobs/names?from_server=test", 200)
	rm.page("/jobs/names", 200)
	rm.page("/jobs/new?kind=backup", 200, "Back up a database", `name="snapshot"`)
	rm.page("/jobs/new?kind=restore", 200, "Restore a backup", `name="replace"`)
	f := url.Values{"kind": {"transfer"}, "from_server": {"test"}, "from_name": {"shop"}, "to_server": {"test"}, "to_name": {"shop"}, "content": {"all"}, "exclude": {"users"}, "limit": {"many"},
		"since": {"yesterday"}, "do": {"plan"}}
	expect(t, rm.post("/jobs", f), 422, "is a whole number", "A time is written as", ">users</textarea>")
	f.Set("limit", "5")
	expect(t, rm.post("/jobs", url.Values{"kind": {"transfer"}, "from_name": {"shop"}}), 422, "server to read from", "server to write to")
	f.Set("since", "2026-12-01T10:00")
	expect(t, rm.post("/jobs", f), 422, `class="flash err"`, `value="2026-12-01T10:00"`)
	expect(t, rm.post("/jobs", url.Values{"kind": {"backup"}, "from_server": {"test"}, "from_name": {"shop"}, "do": {"run"}}), 502, `class="flash err"`)
	expect(t, rm.post("/jobs", url.Values{"kind": {"restore"}, "backup": {"bak_000000000000"}, "to_server": {"test"}, "to_name": {"shop"}}), 404, `class="flash err"`)
	rm.page("/jobs/job_000000000000", 404)
	rm.page("/backups/bak_000000000000", 404)
	expect(t, rm.post("/jobs/job_000000000000/stop", nil), 404)
	expect(t, rm.post("/backups/bak_000000000000/delete", nil), 404)
	rm.page("/backups", 200, "None yet.", "used.")
}

// What a job and a backup look like, which takes a real database to make.
func TestJobAndBackupTemplates(t *testing.T) {
	rm := setupDatabases(t)
	at := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	draw := func(page, name string, data any) string {
		t.Helper()
		w := httptest.NewRecorder()
		rm.srv.renderFragment(w, page, name, data, http.StatusOK)
		if w.Code != 200 {
			t.Fatalf("%s: %d", page, w.Code)
		}
		checkNoInline(t, page, "<!doctype html>"+w.Body.String())
		return w.Body.String()
	}
	contains := func(body string, want ...string) {
		t.Helper()
		for _, s := range want {
			if !strings.Contains(body, s) {
				t.Errorf("no %q in\n%s", s, body)
			}
		}
	}
	j := wire.DatabaseJob{ID: "job_1", Kind: wire.JobTransfer, From: "test/shop", To: "dev/copy", State: wire.JobRunning, By: "agent-1",
		ByKind: "agent", Started: at, Now: []string{"data orders"}, Finished: 2, Total: 5, Bytes: 2048}
	view := func() jobView { return jobView{Job: jobData{CSRF: "tok", DatabaseJob: j}, Took: "10s"} }
	contains(draw("job", "job-state", view()), `hx-get="/jobs/job_1/state"`, `max="5" value="2"`, "data orders", "2.0 KiB", `action="/jobs/job_1/stop"`)
	j.State, j.Ended, j.Recovery = wire.JobFailed, at.Add(time.Minute), "bak_2"
	j.Error, j.Failed = "1 of 5 steps failed", []wire.JobFailure{{Step: "clear", Error: "said <no>"}}
	got := draw("job", "job-state", view())
	contains(got, "1 of 5 steps failed", "said &lt;no&gt;", `href="/backups/bak_2"`)
	for _, s := range []string{"hx-get", "<progress", "/stop"} {
		if strings.Contains(got, s) {
			t.Errorf("a job that ended still has %s", s)
		}
	}
	contains(draw("jobs", "job-list", jobsData{Jobs: []jobRow{{DatabaseJob: j, Title: jobTitle(j), Took: "1m"}}}), "Transfer test/shop to dev/copy", ">failed<")

	b := wire.Backup{ID: "bak_1", Kind: wire.BackupRecovery, Database: "test/shop", Engine: "postgresql", Version: "17.2", Created: at, Size: 4096,
		Partial: true, Tables: []string{"orders"}, RowsFrom: []string{"orders"}}
	contains(draw("backup", "backup-about", b), `href="/databases/test/database?name=shop"`, "part of the database", "Not every row of")
	b.Gone = true
	contains(draw("backups", "backup-list", backupsData{BackupList: wire.BackupList{Backups: []wire.Backup{b}, Used: 4096, Max: 1 << 30}}),
		"server forgotten", "1 table, for recovery", "4.0 KiB of 1.0 GiB used")
	contains(draw("database", "database-contents", wire.DatabaseContents{
		Tables: []wire.DatabaseTable{{Name: "users", Withheld: "denied by policy", Rows: 5}}, Views: []string{"totals"}}),
		">denied by policy<", "totals")
	contains(draw("job-new", "database-names", []string{`a"b`}), `<option value="a&#34;b">`)
	j.Kind, j.From, j.To = wire.JobDrop, "", "dev/copy"
	contains(draw("job", "job-state", view()), "<dt>Database</dt><dd><code>dev/copy</code>")
	contains(draw("job-new", "job-plan", wire.JobPlan{Steps: []string{"drop", "data orders"}, First: []string{"back up"}, Bytes: 100}),
		"<li>data orders</li>", "about 100 B")
}
