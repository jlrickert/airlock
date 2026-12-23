//go:build integration

package itest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/testcert"
	"github.com/jlrickert/airlock/internal/wire"
)

// pg runs SQL as PostgreSQL's superuser on a target, and returns what it
// prints; maria the same in MariaDB.
func pg(t *testing.T, target, db, sql string) string {
	t.Helper()
	return strings.TrimSpace(onTarget(t, target, "runuser -u postgres -- psql -v ON_ERROR_STOP=1 -qtA -d "+db+" <<'SQL'\n"+sql+"\nSQL"))
}

func maria(t *testing.T, target, db, sql string) string {
	t.Helper()
	return strings.TrimSpace(onTarget(t, target, "mariadb -N "+db+" <<'SQL'\n"+sql+"\nSQL"))
}

// emptyCopies leaves dev-pg/dev_shop and dev-maria/dev_blog there, with
// nothing in them.
func emptyCopies(t *testing.T) {
	t.Helper()
	pg(t, "web-2", "postgres", "drop database if exists dev_shop with (force);\ncreate database dev_shop owner app;")
	maria(t, "web-2", "", "drop database if exists dev_blog; create database dev_blog;")
}

// refusal is the error of a refused call.
func refusal(t *testing.T, a *agent, tool string, args map[string]any, code string, want ...string) {
	t.Helper()
	res, body := a.call(tool, args)
	ae, _ := body["error"].(map[string]any)
	msg, _ := ae["message"].(string)
	if !res.IsError || ae["code"] != code {
		t.Errorf("%s %v: %v, want it refused with %s", tool, args, body, code)
	}
	for _, w := range want {
		if !strings.Contains(msg, w) {
			t.Errorf("%s %v: %q lacks %q", tool, args, msg, w)
		}
	}
}

// job starts a job as an agent and waits for it to be done.
func (a *agent) job(tool string, args map[string]any) wire.DatabaseJob {
	a.t.Helper()
	j := a.start(tool, args)
	for j.Running() {
		_, body := a.call("db_job", map[string]any{"job": j.ID, "wait": "30s"})
		j = jobIn(a.t, body)
	}
	if j.State != wire.JobDone {
		a.t.Fatalf("%s %v: %+v\nas the owner sees it:\n%s", tool, args, j, cli(a.t, "job", "show", j.ID))
	}
	return j
}

func (a *agent) start(tool string, args map[string]any) wire.DatabaseJob {
	a.t.Helper()
	res, body := a.call(tool, args)
	if res.IsError {
		a.t.Fatalf("%s %v: %v", tool, args, body)
	}
	return jobIn(a.t, body)
}

func jobIn(t *testing.T, body map[string]any) wire.DatabaseJob {
	t.Helper()
	b, _ := json.Marshal(body["job"])
	var j wire.DatabaseJob
	if err := json.Unmarshal(b, &j); err != nil || j.ID == "" {
		t.Fatalf("no job in %v: %v", body, err)
	}
	return j
}

func ownerJSON[T any](t *testing.T, args ...string) T {
	t.Helper()
	var out T
	raw := cli(t, append([]string{"--json"}, args...)...)
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatalf("airlock %v: %v\n%s", args, err, raw)
	}
	return out
}

// refusedCLI runs a change the owner may not make.
func refusedCLI(t *testing.T, want string, args ...string) {
	t.Helper()
	if out, err := cliIn(nil, args...); err == nil || !strings.Contains(out, want) {
		t.Errorf("airlock %v: %v, want it refused over %q:\n%s", args, err, want, out)
	}
}

// databaseAgent makes a token that reads and backs up what is on the test
// servers and has every database dev_* on the dev ones, as the seeded
// dev-db does.
func databaseAgent(t *testing.T, name string) *agent {
	t.Helper()
	secret := secretOf(t, cli(t, "token", "create", name))
	t.Cleanup(func() { _, _ = cliIn(nil, "token", "revoke", name) })
	cli(t, "token", "grant", name, "--dbserver-tag", "test", "--action", "read", "--action", "backup")
	cli(t, "token", "grant", name, "--dbserver-tag", "dev", "--database", "dev_*", "--action", "backup,write,create,drop")
	return connectAs(t, secret)
}

// kept are the tables of shop the seeded policy denies, by themselves or
// as partitions of one that is.
var kept = []string{"logins", "logins_2026_11", "logins_2026_12", "users"}

func testDatabases(t *testing.T) {
	first := len(seen)
	a := databaseAgent(t, "itest-db")
	t.Run("inspect", func(t *testing.T) { a.t = t; testInspect(t, a) })
	t.Run("transfer", func(t *testing.T) { a.t = t; testTransfer(t, a) })
	t.Run("backup and restore", func(t *testing.T) { a.t = t; testBackups(t, a) })
	t.Run("mariadb", func(t *testing.T) { a.t = t; testMariaDB(t, a) })
	t.Run("new names", func(t *testing.T) { a.t = t; testNewNames(t, a) })
	t.Run("saves that open a way around are refused", testBypasses)
	a.t = t
	t.Run("hostile names", testHostileNames)
	t.Run("a transfer stops with its leave", testStoppedTransfers)
	t.Run("without SSH", testDirect)

	// What the agent was told of the servers, across all of it.
	seenMu.Lock()
	defer seenMu.Unlock()
	for _, s := range seen[first:] {
		for _, leak := range []string{"127.0.0.1", "5432", "3306", "airlock-dev-db", "personal-data", "web-1", "web-2", "db-1", "certificate",
			"deploy", "/state", "password authentication", "@example.com"} {
			if strings.Contains(s, leak) {
				t.Errorf("the agent saw %q in: %.400s", leak, s)
			}
		}
	}
	if logs := compose(t, "logs", "gateway"); strings.Contains(logs, "airlock-dev-db") {
		t.Error("the database password is in airlockd's log")
	}
}

func testInspect(t *testing.T, a *agent) {
	_, body := a.call("db_list", map[string]any{})
	b, _ := json.Marshal(body)
	for _, want := range []string{`"database":"test-pg/shop"`, `"database":"test-maria/blog"`, `"may_create":["dev_*"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("db_list lacks %s: %s", want, b)
		}
	}
	// The databases on the dev servers that are none of the agent's.
	if strings.Contains(string(b), "dev-pg/app") || strings.Contains(string(b), "postgres\"") || len(body["servers"].([]any)) != 4 {
		t.Errorf("db_list: %s", b)
	}
	for db, withheld := range map[string][]string{"test-pg/shop": kept, "test-maria/blog": {"users"}} {
		res, body := a.call("db_inspect", map[string]any{"database": db})
		if res.IsError {
			t.Fatalf("db_inspect %s: %v", db, body)
		}
		var got []string
		for _, row := range body["tables"].([]any) {
			tb := row.(map[string]any)
			name := strings.TrimPrefix(tb["name"].(string), "public.")
			if tb["withheld"] == nil {
				if tb["columns"] == nil {
					t.Errorf("%s.%s has no columns", db, name)
				}
				continue
			}
			got = append(got, name)
			if tb["columns"] != nil || tb["rows"] != nil || tb["bytes"] != nil || tb["withheld"] != "denied by policy" {
				t.Errorf("%s.%s tells too much: %v", db, name, tb)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, withheld) {
			t.Errorf("%s withholds %v, want %v", db, got, withheld)
		}
	}
	owner := ownerJSON[wire.DatabaseContents](t, "database", "inspect", "test-pg/shop")
	for _, tb := range owner.Tables {
		if len(tb.Columns) == 0 {
			t.Errorf("the owner sees no columns of %s", tb.Name)
		}
	}
}

func testTransfer(t *testing.T, a *agent) {
	emptyCopies(t)
	whole := map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop"}
	refusal(t, a, "db_transfer", whole, "refused", kept...)
	// Naming a partition, or a pattern that takes one in, is no way in.
	for _, tables := range [][]string{{"logins_2026_11"}, {"log*"}, {"/user/"}, {"orders", "users"}} {
		refusal(t, a, "db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "tables": tables}, "refused", "exclude them")
	}
	refusal(t, a, "db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "exclude": []string{"users", "logins*"}, "snapshot": true},
		"invalid_params", "snapshot")
	refusal(t, a, "db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "tables": []string{"orders", "customers"},
		"where": map[string]string{"orders": "exists (select from users)"}}, "invalid_params", "only the owner")
	refusal(t, a, "db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-maria/dev_blog", "tables": []string{"orders"}}, "invalid_params", "one engine")
	refusal(t, a, "db_transfer", map[string]any{"from": "dev-pg/dev_shop", "to": "test-pg/shop"}, "refused")

	narrowed := map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "exclude": []string{"users", "logins*"}, "dry_run": true}
	res, body := a.call("db_transfer", narrowed)
	plan, _ := json.Marshal(body["plan"])
	if res.IsError || !strings.Contains(string(plan), "orders") || strings.Contains(string(plan), "users") {
		t.Fatalf("dry run: %v", body)
	}
	if n := pg(t, "web-2", "dev_shop", "select count(*) from pg_class where relnamespace = 'public'::regnamespace"); n != "0" {
		t.Fatalf("the dry run made %s relations", n)
	}
	delete(narrowed, "dry_run")
	a.job("db_transfer", narrowed)
	const sums = "select (select count(*) || md5(string_agg(o::text, '|' order by id)) from orders o), (select count(*) from order_items), (select count(*) from customers)"
	if src, dst := pg(t, "web-1", "shop", "set timezone to utc; "+sums), pg(t, "web-2", "dev_shop", "set timezone to utc; "+sums); src != dst {
		t.Errorf("the copy differs: %s, want %s", dst, src)
	}
	if got := pg(t, "web-2", "dev_shop", "select string_agg(relname, ' ') from pg_class where relname ~ 'user|login' and relnamespace = 'public'::regnamespace"); got != "" {
		t.Errorf("the copy has %s", got)
	}

	// What is replaced is backed up first, and rows can be narrowed.
	j := a.job("db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "tables": []string{"orders", "order_items"}, "content": "replace_rows",
		"limit": 10, "time_column": "created_at"})
	if j.Recovery == "" {
		t.Errorf("no recovery backup: %+v", j)
	}
	if got := pg(t, "web-2", "dev_shop", "select count(*), min(id) from orders"); got != "10|4991" {
		t.Errorf("the newest 10 orders: %s", got)
	}

	// A destination that a policy keeps a table of.
	cli(t, "policy", "create", "itest-dest", "--dbserver", "dev-pg", "--deny-table", "customers")
	refusal(t, a, "db_transfer", map[string]any{"from": "test-pg/shop", "to": "dev-pg/dev_shop", "tables": []string{"orders"}}, "refused")
	cli(t, "policy", "delete", "itest-dest")

	// The owner is not bound by the rules, except read_only.
	emptyCopies(t)
	cli(t, "database", "transfer", "test-pg/shop", "dev-pg/dev_shop")
	if got := pg(t, "web-2", "dev_shop", "select (select count(*) from users), (select count(*) from logins)"); got != "500|3000" {
		t.Errorf("the owner's copy: %s", got)
	}
	cli(t, "dbserver", "update", "dev-pg", "--read-only")
	refusedCLI(t, "read-only", "database", "transfer", "test-pg/shop", "dev-pg/dev_shop")
	refusedCLI(t, "read-only", "database", "create", "dev-pg/dev_x")
	refusedCLI(t, "read-only", "database", "drop", "dev-pg/dev_shop")
	refusal(t, a, "db_drop", map[string]any{"database": "dev-pg/dev_shop"}, "refused")
	cli(t, "dbserver", "update", "dev-pg", "--read-only=false")
}

func testBackups(t *testing.T, a *agent) {
	emptyCopies(t)
	refusal(t, a, "db_backup", map[string]any{"database": "test-pg/shop"}, "refused", kept...)
	mine := a.job("db_backup", map[string]any{"database": "test-pg/shop", "tables": []string{"customers", "orders", "order_items"}})
	full := ownerJSON[wire.DatabaseJob](t, "database", "backup", "test-pg/shop")
	if mine.Backup == "" || full.Backup == "" {
		t.Fatalf("backups %+v, %+v", mine, full)
	}

	// The agent sees the owner's backup, and what it may not take of it.
	_, body := a.call("db_backups", map[string]any{})
	b, _ := json.Marshal(body)
	var list wire.BackupList
	_ = json.Unmarshal(b, &list)
	withheld := map[string]int{}
	for _, b := range list.Backups {
		withheld[b.ID] = len(b.Withheld)
	}
	if n, ok := withheld[mine.Backup]; !ok || n != 0 || withheld[full.Backup] != len(kept) {
		t.Errorf("withheld tables by backup: %v", withheld)
	}
	refusal(t, a, "db_restore", map[string]any{"backup": full.Backup, "to": "dev-pg/dev_shop"}, "refused", kept...)
	refusal(t, a, "db_restore", map[string]any{"backup": full.Backup, "to": "dev-pg/dev_shop", "tables": []string{"users"}}, "invalid_params", "whole")

	// A table denied after the backup is as denied in it.
	cli(t, "policy", "update", "personal-data", "--add-deny-table", "orders")
	refusal(t, a, "db_restore", map[string]any{"backup": mine.Backup, "to": "dev-pg/dev_shop"}, "refused", "orders")
	cli(t, "policy", "update", "personal-data", "--remove-deny-table", "orders")

	a.job("db_restore", map[string]any{"backup": mine.Backup, "to": "dev-pg/dev_shop"})
	if got := pg(t, "web-2", "dev_shop", "select (select count(*) from orders), (select count(*) from customers)"); got != "5000|500" {
		t.Errorf("restored %s", got)
	}
	refusal(t, a, "db_restore", map[string]any{"backup": mine.Backup, "to": "dev-pg/dev_shop"}, "invalid_params", "not empty")
	if j := a.job("db_restore", map[string]any{"backup": mine.Backup, "to": "dev-pg/dev_shop", "replace": true}); j.Recovery == "" {
		t.Errorf("no recovery backup: %+v", j)
	}

	// The owner restores all of it, users too.
	emptyCopies(t)
	cli(t, "backup", "restore", full.Backup, "--to", "dev-pg/dev_shop")
	if got := pg(t, "web-2", "dev_shop", "select (select count(*) from users), (select count(*) from logins)"); got != "500|3000" {
		t.Errorf("the owner restored %s", got)
	}

	if modes := compose(t, "exec", "-T", "gateway", "sh", "-c", "find /state/backups -perm /077"); strings.TrimSpace(modes) != "" {
		t.Errorf("others may read:\n%s", modes)
	}
	for _, b := range ownerJSON[wire.BackupList](t, "backup", "list").Backups {
		cli(t, "backup", "delete", b.ID)
	}
	if left := compose(t, "exec", "-T", "gateway", "sh", "-c", "ls /state/backups"); strings.TrimSpace(left) != "" {
		t.Errorf("deleting backups left %s", left)
	}
}

func testMariaDB(t *testing.T, a *agent) {
	refusal(t, a, "db_transfer", map[string]any{"from": "test-maria/blog", "to": "dev-maria/dev_blog"}, "refused", "users")

	// MariaDB's databases can read each other, so an agent changes none on a
	// server where a policy keeps something back.
	beside := secretOf(t, cli(t, "token", "create", "itest-beside"))
	defer cli(t, "token", "revoke", "itest-beside")
	cli(t, "token", "grant", "itest-beside", "--dbserver-tag", "test", "--database", "dev_*", "--action", "write,create,drop")
	cli(t, "token", "grant", "itest-beside", "--dbserver", "dev-maria", "--database", "dev_*", "--action", "create")
	b := connectAs(t, beside)
	refusal(t, b, "db_inspect", map[string]any{"database": "test-maria/blog"}, "refused", "not available")
	refusal(t, b, "db_create", map[string]any{"database": "test-maria/dev_beside"}, "refused", "not available")
	if got := maria(t, "web-1", "", "show databases like 'dev%'"); got != "" {
		t.Errorf("beside blog there is %s", got)
	}

	a.job("db_transfer", map[string]any{"from": "test-maria/blog", "to": "dev-maria/dev_blog", "exclude": []string{"users"}})
	const sums = "select (select count(*) from posts), (select md5(group_concat(md5(concat(id, title, created_at)) order by id)) from posts), (select count(*) from comments)"
	if src, dst := maria(t, "web-1", "blog", sums), maria(t, "web-2", "dev_blog", sums); src != dst {
		t.Errorf("the copy differs: %s, want %s", dst, src)
	}
	if got := maria(t, "web-2", "dev_blog", "show tables like 'users'; show triggers"); strings.Contains(got, "users") || !strings.Contains(got, "comments_trim") {
		t.Errorf("the copy has %s", got)
	}
	j := a.job("db_backup", map[string]any{"database": "test-maria/blog", "exclude": []string{"users"}})
	a.job("db_restore", map[string]any{"backup": j.Backup, "to": "dev-maria/dev_blog", "replace": true})
	if src, dst := maria(t, "web-1", "blog", sums), maria(t, "web-2", "dev_blog", sums); src != dst {
		t.Errorf("restored %s, want %s", dst, src)
	}
}

// testNewNames makes databases by transferring into names that are not
// there, and drops them, as the owner and as an agent held to dev_*.
func testNewNames(t *testing.T, a *agent) {
	listed := func(server string) []string {
		var out []string
		for _, d := range ownerJSON[[]wire.ServerDatabases](t, "database", "list", server)[0].Databases {
			out = append(out, d.Name)
		}
		return out
	}
	for _, e := range []struct {
		from, server string
		exclude      []string
		count        func(db string) string
	}{
		{"test-pg/shop", "dev-pg", []string{"users", "logins*"}, func(db string) string { return pg(t, "web-2", db, "select count(*) from orders") }},
		{"test-maria/blog", "dev-maria", []string{"users"}, func(db string) string { return maria(t, "web-2", db, "select count(*) from posts") }},
	} {
		at := func(name string) string { return e.server + "/" + name }
		// The owner: into a new name, look, drop, and back from the backup.
		refusedCLI(t, "exist", "database", "transfer", e.from, at("dev_mine"))
		cli(t, "database", "transfer", e.from, at("dev_mine"), "--create-database")
		want := e.count("dev_mine")
		if !slices.Contains(listed(e.server), "dev_mine") || want == "0" {
			t.Errorf("%s has %v, with %s rows", e.server, listed(e.server), want)
		}
		refusedCLI(t, "already", "database", "create", at("dev_mine"))
		dropped := ownerJSON[wire.DatabaseJob](t, "database", "drop", at("dev_mine"))
		if dropped.Recovery == "" || slices.Contains(listed(e.server), "dev_mine") {
			t.Errorf("dropped %+v, left %v", dropped, listed(e.server))
		}
		cli(t, "backup", "restore", dropped.Recovery, "--to", at("dev_mine"), "--create-database")
		if got := e.count("dev_mine"); got != want {
			t.Errorf("restored %s rows of %s", got, want)
		}
		cli(t, "database", "drop", at("dev_mine"), "--no-recovery")

		// Names that are quotes, slashes or in another case are names.
		for _, name := range []string{"dev_a/b", `dev_"x'; drop database app; --`, "dev_`x`", "dev_A"} {
			cli(t, "database", "create", at(name))
			if !slices.Contains(listed(e.server), name) {
				t.Errorf("%s: no %q in %v", e.server, name, listed(e.server))
			}
			cli(t, "database", "drop", at(name))
			if slices.Contains(listed(e.server), name) {
				t.Errorf("%s still has %q", e.server, name)
			}
		}
		refusedCLI(t, "", "database", "create", at("dev_a\nb"))

		// The agent: the same inside its pattern, and nothing outside it.
		move := map[string]any{"from": e.from, "to": at("dev_agent"), "exclude": e.exclude}
		refusal(t, a, "db_transfer", move, "invalid_params", "does not exist")
		move["create_database"] = true
		refusal(t, a, "db_transfer", map[string]any{"from": e.from, "to": at("dev_agent"), "create_database": true}, "refused", "users")
		if slices.Contains(listed(e.server), "dev_agent") {
			t.Error("a refused transfer made its destination")
		}
		a.job("db_transfer", move)
		if got := e.count("dev_agent"); got != want {
			t.Errorf("the agent copied %s rows of %s", got, want)
		}
		j := a.job("db_drop", map[string]any{"database": at("dev_agent")})
		if j.Recovery == "" || slices.Contains(listed(e.server), "dev_agent") {
			t.Errorf("the agent dropped %+v, left %v", j, listed(e.server))
		}
		if res, body := a.call("db_create", map[string]any{"database": at("dev_empty")}); res.IsError {
			t.Errorf("db_create: %v", body)
		}
		refusal(t, a, "db_create", map[string]any{"database": at("dev_empty")}, "invalid_params", "already")
		a.job("db_drop", map[string]any{"database": at("dev_empty")})
		// What is there and what is not get one answer.
		for _, name := range []string{"app", "blog", "other", "DEV_x", "postgres", "mysql", "dev"} {
			for _, tool := range []string{"db_inspect", "db_create", "db_drop"} {
				refusal(t, a, tool, map[string]any{"database": at(name)}, "refused", "not available to this token")
			}
			refusal(t, a, "db_transfer", map[string]any{"from": e.from, "to": at(name), "exclude": e.exclude, "create_database": true}, "refused",
				"not available to this token")
		}
	}
	for _, own := range []string{"dev-pg/postgres", "dev-pg/template1", "dev-maria/mysql", "dev-maria/SYS"} {
		refusedCLI(t, "server's own", "database", "drop", own)
	}

	// A policy takes an action back that the token was granted.
	cli(t, "database", "create", "dev-pg/dev_stays")
	cli(t, "policy", "create", "itest-no-drop", "--dbserver-tag", "dev", "--database", "dev_stays", "--deny-action", "drop")
	refusal(t, a, "db_drop", map[string]any{"database": "dev-pg/dev_stays"}, "refused")
	cli(t, "policy", "delete", "itest-no-drop")
	a.job("db_drop", map[string]any{"database": "dev-pg/dev_stays"})
	for _, b := range ownerJSON[wire.BackupList](t, "backup", "list").Backups {
		cli(t, "backup", "delete", b.ID)
	}
}

// testBypasses tries to give a token a way around a policy, from each side
// a change can come from.
func testBypasses(t *testing.T) {
	// web-1 allows shells and has PostgreSQL's port and socket.
	cli(t, "token", "create", "itest-around", "--connection", "web-1")
	defer cli(t, "token", "revoke", "itest-around")
	cli(t, "token", "grant", "itest-around", "--dbserver", "test-pg", "--action", "read")
	refusedCLI(t, "a shell", "token", "update", "itest-around", "--shell")
	refusedCLI(t, "tunnel port 5432", "token", "update", "itest-around", "--add-tunnel-port", "5432")
	refusedCLI(t, "service pg, a socket", "token", "update", "itest-around", "--add-service", "pg")
	refusedCLI(t, "around", "token", "grant", "dev-agent", "--dbserver", "test-pg", "--action", "read")

	// From the connection's side.
	cli(t, "token", "create", "itest-around-2", "--connection", "web-2", "--shell")
	defer cli(t, "token", "revoke", "itest-around-2")
	cli(t, "token", "grant", "itest-around-2", "--dbserver", "dev-pg", "--action", "read")
	cli(t, "policy", "create", "itest-side", "--dbserver", "dev-pg", "--deny-table", "users")
	refusedCLI(t, "a shell", "connection", "update", "web-2", "--allow-shell")
	cli(t, "policy", "delete", "itest-side")

	// From the policy's, and from the database server's by its tag.
	cli(t, "connection", "update", "web-2", "--allow-shell")
	defer cli(t, "connection", "update", "web-2", "--allow-shell=false")
	refusedCLI(t, "a shell", "policy", "create", "itest-side", "--dbserver", "dev-pg", "--deny-table", "users")
	refusedCLI(t, "a shell", "policy", "update", "personal-data", "--add-dbserver-tag", "dev")
	refusedCLI(t, "a shell", "dbserver", "update", "dev-pg", "--add-tag", "test")

	if uses := ownerJSON[wire.DatabaseRules](t, "database", "rules", "test-pg/shop").Uses; !slices.ContainsFunc(uses,
		func(u wire.DatabaseUse) bool { return u.Token == "dev-db" && len(u.Around) > 0 }) {
		t.Errorf("no word of dev-db's scripts on the shop's server: %+v", uses)
	}
	if got := ownerJSON[store.Token](t, "token", "show", "itest-around"); got.Shell || len(got.TunnelPorts) > 0 {
		t.Errorf("a refused change was saved: %+v", got)
	}
}

// testHostileNames moves objects whose names and comments are commands to
// the client programs, had they run what they read.
func testHostileNames(t *testing.T) {
	emptyCopies(t)
	const cmd = `\! touch /tmp/pwned`
	pg(t, "web-1", "shop", fmt.Sprintf(`set role app;
create table "x
%[1]s
y" (id int primary key, "a
%[1]s
" text);
insert into "x
%[1]s
y" values (1, 'a
%[1]s
\.
%[1]s
');
comment on table "x
%[1]s
y" is '
%[1]s
';`, cmd))
	defer pg(t, "web-1", "shop", "drop table \"x\n"+cmd+"\ny\"")
	cli(t, "database", "transfer", "test-pg/shop", "dev-pg/dev_shop")
	if got := pg(t, "web-2", "dev_shop", "select count(*) from pg_class where relname like 'x%y' and relkind = 'r'"); got != "1" {
		t.Errorf("the table did not arrive: %s", got)
	}
	j := ownerJSON[wire.DatabaseJob](t, "database", "backup", "test-pg/shop")
	cli(t, "backup", "restore", j.Backup, "--to", "dev-pg/dev_shop", "--replace")

	for _, c := range []string{`\! touch /tmp/pwned`, `system touch /tmp/pwned`} {
		maria(t, "web-1", "blog", fmt.Sprintf("create or replace table hostile (id int primary key, body text) comment '\n%[1]s\n';\n"+
			"insert into hostile values (1, '\n%[1]s\n');\ncreate or replace view hostile_view as select '\n%[1]s\n' as x;", strings.ReplaceAll(c, `\`, `\\`)))
		cli(t, "database", "transfer", "test-maria/blog", "dev-maria/dev_blog")
		if src, dst := maria(t, "web-1", "blog", "select md5(body) from hostile"), maria(t, "web-2", "dev_blog", "select md5(body) from hostile"); src != dst {
			t.Errorf("the row changed on the way: %s, want %s", dst, src)
		}
	}
	defer maria(t, "web-1", "blog", "drop view hostile_view; drop table hostile")

	for _, where := range []string{"gateway", "web-1", "web-2"} {
		if out := compose(t, "exec", "-T", where, "sh", "-c", "ls /tmp"); strings.Contains(out, "pwned") {
			t.Errorf("a command in a name ran on %s", where)
		}
	}
}

// testStoppedTransfers takes away what a transfer runs by, while it runs:
// the token, the leave to take a table, and what a server without SSH is
// reached by. The network of the source is slowed so that there is time to.
func testStoppedTransfers(t *testing.T) {
	stopTransfers(t, "web-1", "test-pg", map[string][]string{
		"itest-db-revoked": {"token", "revoke", "itest-db-revoked"},
		"itest-db-policy":  {"policy", "create", "itest-late", "--dbserver", "test-pg", "--deny-table", "big"},
	})
	defer cli(t, "dbserver", "update", "direct-pg", "--tls", "verify", "--ca-file", filepath.Join(stateDir, "tls", "ca.crt"))
	stopTransfers(t, "db-1", "direct-pg", map[string][]string{
		"itest-db-direct": {"policy", "create", "itest-late", "--dbserver", "direct-pg", "--deny-table", "big"},
		"itest-db-tls":    {"dbserver", "update", "direct-pg", "--tls", "unverified"},
	})
}

// stopTransfers starts a transfer from server, which is on the target on,
// for each new token, and stops it with a command.
func stopTransfers(t *testing.T, on, server string, by map[string][]string) {
	pg(t, on, "shop", "set role app; create table big as select g as id, repeat(md5(g::text), 32) as pad from generate_series(1, 100000) g; analyze big;")
	defer pg(t, on, "shop", "drop table big")
	// The burst holds the largest packet: rootless podman's are of 64 KB.
	onTarget(t, on, "tc qdisc add dev eth0 root tbf rate 40mbit burst 128kb latency 400ms")
	defer onTarget(t, on, "tc qdisc del dev eth0 root")

	for name, take := range by {
		emptyCopies(t)
		a := databaseAgent(t, name)
		cli(t, "token", "grant", name, "--dbserver", server, "--action", "read")
		j := a.start("db_transfer", map[string]any{"from": server + "/shop", "to": "dev-pg/dev_shop", "tables": []string{"big"}})
		eventually(t, 60e9, "the transfer to move rows", func() bool {
			return ownerJSON[wire.DatabaseJob](t, "job", "show", j.ID).Bytes > 0
		})
		cli(t, take...)
		var got wire.DatabaseJob
		eventually(t, 15e9, "the transfer to stop", func() bool {
			got = ownerJSON[wire.DatabaseJob](t, "job", "show", j.ID)
			return !got.Running()
		})
		if got.State != wire.JobStopped || !strings.Contains(got.Error, "token") {
			t.Errorf("%v: the transfer ended as %+v", take, got)
		}
		eventually(t, 15e9, "the client programs to end", func() bool {
			return !strings.Contains(compose(t, "exec", "-T", "gateway", "sh", "-c", "cat /proc/[0-9]*/comm"), "pg_dump")
		})
		_, _ = cliIn(nil, "policy", "delete", "itest-late")
	}
	cli(t, "job", "list")
}

// testDirect works on the servers of db-1, which airlockd connects to
// itself, over TLS.
func testDirect(t *testing.T) {
	ca := filepath.Join(stateDir, "tls", "ca.crt")
	if out, err := cliIn(bytes.NewReader([]byte("airlock-dev-db\n")), "dbserver", "create", "direct-maria", "--host", "db-1", "--ca-file", ca,
		"--engine", "mariadb", "--user", "app", "--tag", "direct", "--password-stdin"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	defer cli(t, "dbserver", "delete", "direct-maria")
	_, other := testcert.New(t, time.Now().Add(time.Hour), "db-1")
	otherCA := filepath.Join(t.TempDir(), "other.crt")
	if err := os.WriteFile(otherCA, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}

	secret := secretOf(t, cli(t, "token", "create", "itest-direct"))
	defer cli(t, "token", "revoke", "itest-direct")
	cli(t, "token", "grant", "itest-direct", "--dbserver-tag", "test", "--action", "read")
	cli(t, "token", "grant", "itest-direct", "--dbserver-tag", "direct", "--database", "dev_*", "--action", "backup,write,create,drop")
	cli(t, "token", "grant", "itest-direct", "--dbserver-tag", "direct", "--database", "shop", "--database", "blog", "--action", "backup")
	a := connectAs(t, secret)

	for _, e := range []struct {
		server, from, own string
		exclude           []string
		count             func(db string) string
	}{
		{"direct-pg", "test-pg/shop", "shop", []string{"users", "logins*"}, func(db string) string { return pg(t, "db-1", db, "select count(*) from orders") }},
		{"direct-maria", "test-maria/blog", "blog", []string{"users"}, func(db string) string { return maria(t, "db-1", db, "select count(*) from posts") }},
	} {
		t.Run(e.server, func(t *testing.T) {
			a.t = t
			// What the certificate is held to, and what is not.
			cli(t, "dbserver", "test", e.server)
			for _, c := range []struct {
				refused string
				set     []string
			}{
				{"certificate", []string{"--ca-file="}},
				{"certificate", []string{"--ca-file", otherCA}},
				{"not db-alias", []string{"--host", "db-alias", "--ca-file", ca}},
				{"", []string{"--tls", "unverified"}},
				{"", []string{"--tls", "plain"}},
				{"", []string{"--host", "db-1", "--tls", "verify", "--ca-file", ca}},
			} {
				cli(t, append([]string{"dbserver", "update", e.server}, c.set...)...)
				if c.refused == "" {
					cli(t, "dbserver", "test", e.server)
					continue
				}
				refusedCLI(t, c.refused, "dbserver", "test", e.server)
				res, body := a.call("db_inspect", map[string]any{"database": e.server + "/dev_x"})
				if !res.IsError {
					t.Errorf("%v: the agent got in: %v", c.set, body)
				}
			}

			// The same work as over SSH.
			at := e.server + "/dev_copy"
			a.job("db_transfer", map[string]any{"from": e.from, "to": at, "exclude": e.exclude, "create_database": true})
			want := e.count("dev_copy")
			b := a.job("db_backup", map[string]any{"database": at})
			a.job("db_restore", map[string]any{"backup": b.Backup, "to": at, "replace": true})
			if got := e.count("dev_copy"); got != want || got == "0" {
				t.Errorf("restored %s rows of %s", got, want)
			}
			a.job("db_drop", map[string]any{"database": at})
			refusedCLI(t, "exist", "database", "transfer", e.from, at)

			// And the same rules.
			cli(t, "policy", "create", "itest-side", "--dbserver", e.server, "--deny-table", "users")
			defer cli(t, "policy", "delete", "itest-side")
			refusal(t, a, "db_backup", map[string]any{"database": e.server + "/" + e.own}, "refused", "users")
		})
	}
	a.t = t
	t.Run("compressed", testCompressed)

	// One server is recorded once, and a connection to its host is a way
	// around what is kept back there.
	fp := strings.Fields(onTarget(t, "db-1", "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"))[1]
	cli(t, "connection", "create", "itest-db-host", "--host", "db-1", "--user", "deploy", "--credential", "deploy-key", "--host-key-fingerprint", fp, "--allow-shell", "--tunnel-port", "5432")
	defer cli(t, "connection", "delete", "itest-db-host")
	refusedCLI(t, "direct-pg", "dbserver", "create", "again", "--connection", "itest-db-host", "--engine", "postgresql", "--user", "app", "--no-password")
	refusedCLI(t, "direct-pg", "dbserver", "create", "again", "--host", "DB-1", "--engine", "postgresql", "--user", "app", "--no-password")
	cli(t, "policy", "create", "itest-side", "--dbserver-tag", "direct", "--deny-table", "users")
	defer cli(t, "policy", "delete", "itest-side")
	refusedCLI(t, "a shell", "token", "update", "itest-direct", "--add-connection", "itest-db-host", "--shell")
	refusedCLI(t, "tunnel port 5432", "token", "update", "itest-direct", "--add-connection", "itest-db-host", "--add-tunnel-port", "5432")
	cli(t, "token", "update", "itest-direct", "--add-connection", "web-1", "--add-tunnel-port", "8080")
}

// testCompressed moves a database with compression on: the server says it
// sent less, directly and through SSH, and what arrives is the same.
func testCompressed(t *testing.T) {
	refusedCLI(t, "only MariaDB", "dbserver", "update", "direct-pg", "--compress")
	defer cli(t, "dbserver", "update", "dev-maria", "--compress=false")
	const sums = "select (select count(*) from posts), (select md5(group_concat(md5(concat(id, title, created_at)) order by id)) from posts), (select count(*) from comments)"
	for server, on := range map[string]string{"test-maria": "web-1", "direct-maria": "db-1"} {
		move := func(compress string) int {
			emptyCopies(t)
			cli(t, "dbserver", "update", server, compress)
			cli(t, "dbserver", "update", "dev-maria", compress)
			sent := func() int {
				n, err := strconv.Atoi(maria(t, on, "", "select variable_value from information_schema.global_status where variable_name = 'bytes_sent'"))
				if err != nil {
					t.Fatal(err)
				}
				return n
			}
			before := sent()
			cli(t, "database", "transfer", server+"/blog", "dev-maria/dev_blog")
			n := sent() - before
			if src, dst := maria(t, on, "blog", sums), maria(t, "web-2", "dev_blog", sums); src != dst {
				t.Errorf("%s, %s: the copy differs: %s, want %s", server, compress, dst, src)
			}
			return n
		}
		without, with := move("--compress=false"), move("--compress")
		if with*2 > without {
			t.Errorf("%s sent %d bytes compressed, and %d without", server, with, without)
		}
		b := ownerJSON[wire.DatabaseJob](t, "database", "backup", server+"/blog").Backup
		cli(t, "backup", "restore", b, "--to", "dev-maria/dev_blog", "--replace")
		if src, dst := maria(t, on, "blog", sums), maria(t, "web-2", "dev_blog", sums); src != dst {
			t.Errorf("%s: restored %s, want %s", server, dst, src)
		}
		cli(t, "dbserver", "update", server, "--compress=false")
	}
}
