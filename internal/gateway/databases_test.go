package gateway

import (
	"context"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

// setupDatabases is setup with database servers that cannot be reached:
// test, where a policy denies the table users of shop and closes hr, dev,
// and archive, which is read-only.
func setupDatabases(t *testing.T) *env {
	t.Helper()
	return setupWith(t, func(st *store.Store, cfg *Config) {
		for _, d := range []store.DatabaseServer{
			{Name: "test", Port: 5433, Tags: []string{"prod"}},
			{Name: "dev"},
			{Name: "archive", Port: 5434, ReadOnly: true},
		} {
			d.Connection, d.Engine, d.User = "db-1", store.EnginePostgreSQL, "app"
			must(t, func() error { _, err := st.CreateDatabaseServer(d); return err })
		}
		for _, p := range []store.DatabasePolicy{
			{Name: "personal", Servers: store.Scope{Names: []string{"test"}}, Databases: []string{"shop"}, DenyTables: []string{"users"}},
			{Name: "closed", Servers: store.Scope{Names: []string{"test"}}, Databases: []string{"hr"}},
		} {
			must(t, func() error { _, err := st.CreateDatabasePolicy(p); return err })
		}
		reg := live.New(live.Config{Store: st})
		dbs, err := database.New(database.Config{Store: st, Vault: &vault.State{}, Transport: cfg.Transport.(*fake.Transport),
			Access: access.New(st, nil), Live: reg, Audit: cfg.Audit, BackupsDir: filepath.Join(t.TempDir(), "backups")})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = reg.Close(context.Background())
			dbs.Close()
		})
		cfg.Databases = dbs
	})
}

// grant gives actions with the databases of a server that names match, or
// with all of them.
func grant(actions, server string, names ...string) store.DatabaseGrant {
	return store.DatabaseGrant{Servers: store.Scope{Names: []string{server}}, Databases: names, Actions: strings.Fields(actions)}
}

func databaseToolsOf(t *testing.T, cs *mcp.ClientSession) string {
	t.Helper()
	return strings.Join(slices.DeleteFunc(toolNames(t, cs), func(n string) bool { return !strings.HasPrefix(n, "db_") }), " ")
}

// A token is offered the tools its grants have a use for.
func TestDatabaseToolsOffered(t *testing.T) {
	e := setupDatabases(t)
	for name, c := range map[string]struct {
		grants []store.DatabaseGrant
		want   string
	}{
		"nothing":  {nil, ""},
		"reads":    {[]store.DatabaseGrant{grant("read", "test", "shop")}, "db_inspect db_list"},
		"writes":   {[]store.DatabaseGrant{grant("write", "dev")}, "db_inspect db_list"},
		"backs-up": {[]store.DatabaseGrant{grant("backup", "test")}, "db_backup db_backups db_inspect db_job db_list"},
		"moves":    {[]store.DatabaseGrant{grant("read", "test"), grant("write", "dev", "jr_*")}, "db_inspect db_job db_list db_transfer"},
		"restores": {[]store.DatabaseGrant{grant("backup", "test", "shop"), grant("write", "dev")},
			"db_backup db_backups db_inspect db_job db_list db_restore"},
		"makes": {[]store.DatabaseGrant{grant("create", "dev", "jr_*")}, "db_create db_inspect db_list"},
		"drops": {[]store.DatabaseGrant{grant("drop", "dev", "jr_*")}, "db_drop db_inspect db_job db_list"},
		// Neither may be changed: one server is read-only, and one database
		// has a table kept back.
		"no-writes": {[]store.DatabaseGrant{grant("read write create drop", "test", "shop"), grant("read write create drop", "archive")},
			"db_inspect db_list"},
	} {
		if got := databaseToolsOf(t, e.connect(e.token(store.Token{Name: name, Databases: c.grants}), nil)); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestDatabaseToolsFollowGrants(t *testing.T) {
	e := setupDatabases(t)
	changed := make(chan struct{}, 10)
	cs := e.connect(e.token(store.Token{Name: "ci", Databases: []store.DatabaseGrant{grant("backup", "test")}}), func() { changed <- struct{}{} })
	if got := databaseToolsOf(t, cs); got == "" {
		t.Fatal("no database tools")
	}
	must(t, func() error {
		_, err := e.st.UpdateToken("ci", func(tk *store.Token) error { tk.Databases = nil; return nil })
		return err
	})
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("the session was not told")
	}
	if got := databaseToolsOf(t, cs); got != "" {
		t.Errorf("still offers %s", got)
	}
}

func TestDatabaseTools(t *testing.T) {
	e := setupDatabases(t)
	cs := e.connect(e.token(store.Token{Name: "ci", Databases: []store.DatabaseGrant{
		grant("read backup", "test"), grant("write backup", "dev"), grant("create drop", "dev", "jr_*")}}), nil)

	// The servers do not answer: each says so, and what may be made on it.
	_, body := call(t, cs, builtin.DBList, map[string]any{})
	b, _ := json.Marshal(body)
	const down = `"error":{"code":"target_unavailable","message":"the database is not available right now"}`
	want := `{"servers":[{"databases":[],"engine":"postgresql",` + down + `,"may_create":["jr_*"],"server":"dev"},` +
		`{"databases":[],"engine":"postgresql",` + down + `,"server":"test","tags":["prod"]}],"untrusted_content":true}`
	if string(b) != want {
		t.Errorf("db_list:\n%s\nwant\n%s", b, want)
	}
	_, body = call(t, cs, builtin.DBList, map[string]any{"server": "test"})
	if l, _ := body["servers"].([]any); len(l) != 1 {
		t.Errorf("db_list of one server: %v", body)
	}

	// A tool says which databases it may be used with.
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		raw, _ := json.Marshal(tl.InputSchema)
		s := string(raw)
		if tl.Name == builtin.DBTransfer && (!strings.Contains(s, "You may use: any on test.") || !strings.Contains(s, "You may use: any on dev.") ||
			!strings.Contains(s, "create_database")) {
			t.Errorf("db_transfer offers %s", s)
		}
		if tl.Name == builtin.DBDrop && !strings.Contains(s, "You may use: jr_* on dev.") {
			t.Errorf("db_drop offers %s", s)
		}
		for _, no := range []string{"archive", "personal", "closed", "hr", `"where"`, "no_recovery"} {
			if strings.HasPrefix(tl.Name, "db_") && strings.Contains(strings.ReplaceAll(s, "three", ""), no) {
				t.Errorf("%s tells of %s", tl.Name, no)
			}
		}
	}

	const notYours = "not available to this token"
	for _, c := range []struct {
		tool, args, code, message string
	}{
		{builtin.DBList, `{"server":"archive"}`, CodeRefused, notYours},
		{builtin.DBList, `{"server":"nope"}`, CodeRefused, notYours},
		{builtin.DBInspect, `{"database":"archive/shop"}`, CodeRefused, notYours},
		{builtin.DBInspect, `{"database":"nope/shop"}`, CodeRefused, notYours},
		{builtin.DBInspect, `{"database":"test/hr"}`, CodeRefused, notYours},
		{builtin.DBInspect, `{"database":"test/postgres"}`, CodeRefused, notYours},
		{builtin.DBInspect, `{"database":"shop"}`, CodeInvalidParams, "write SERVER/DATABASE"},
		{builtin.DBInspect, `{"database":"test/shop","host":"x"}`, CodeInvalidParams, "do not fit"},
		{builtin.DBInspect, `{"database":7}`, CodeInvalidParams, "database has the wrong type"},
		{builtin.DBInspect, `{"database":"test/shop"}`, CodeTargetUnavailable, "not available right now"},
		{builtin.DBTransfer, `{"from":"dev/copy","to":"test/shop"}`, CodeRefused, notYours},
		{builtin.DBTransfer, `{"from":"test/shop","to":"dev/copy","create_database":true}`, CodeRefused, notYours},
		{builtin.DBTransfer, `{"from":"test/shop","to":"dev/copy","where":{"orders":"exists (select 1 from users)"}}`, CodeInvalidParams, "only the owner"},
		{builtin.DBTransfer, `{"from":"test/shop","to":"dev/copy","no_recovery":true}`, CodeInvalidParams, "only the owner"},
		{builtin.DBTransfer, `{"from":"test/shop","to":"dev/copy","snapshot":true}`, CodeInvalidParams, "one snapshot"},
		{builtin.DBRestore, `{"backup":"bak_000000000000","to":"dev/copy"}`, CodeNotFound, "no such backup"},
		{builtin.DBCreate, `{"database":"dev/copy"}`, CodeRefused, notYours},
		{builtin.DBCreate, `{"database":"test/jr_x"}`, CodeRefused, notYours},
		{builtin.DBCreate, `{"database":"dev/jr_x"}`, CodeTargetUnavailable, "not available right now"},
		{builtin.DBDrop, `{"database":"dev/copy"}`, CodeRefused, notYours},
		{builtin.DBDrop, `{"database":"dev/jr_x","no_recovery":true}`, CodeInvalidParams, "only the owner"},
		{builtin.DBJob, `{"job":"job_000000000000"}`, CodeNotFound, "no such job"},
		{builtin.DBJob, `{"wait":"5s"}`, CodeInvalidParams, "need a job"},
		{builtin.DBJob, `{"job":"job_000000000000","wait":"2h"}`, CodeInvalidParams, "at most 1m"},
	} {
		res, body := call(t, cs, c.tool, json.RawMessage(c.args))
		ae, _ := body["error"].(map[string]any)
		if !res.IsError || ae["code"] != c.code || !strings.Contains(ae["message"].(string), c.message) {
			t.Errorf("%s %s: %v, want %s: %s", c.tool, c.args, body, c.code, c.message)
		}
	}
	_, body = call(t, cs, builtin.DBJob, map[string]any{})
	if jobs, ok := body["jobs"].([]any); !ok || len(jobs) != 0 {
		t.Errorf("jobs %v", body)
	}
	recs, _ := e.ring.Read(0, audit.Filter{Tool: builtin.DBInspect}, 100)
	if len(recs) == 0 {
		t.Error("db_inspect left no record")
	}
}
