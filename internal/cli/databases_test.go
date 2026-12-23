package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/testcert"
	"github.com/jlrickert/airlock/internal/transport/fake"
)

// databaseHarness is a harness with databases, whose servers cannot be
// reached, and the connection web-1.
func databaseHarness(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	reg := live.New(live.Config{Store: h.st})
	// Stands in for the client programs, which this machine may not have.
	program := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(program, []byte("#!/bin/sh\necho 'psql (PostgreSQL) 18.1'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	dbs, err := database.New(database.Config{Store: h.st, Vault: h.vs, Transport: &fake.Transport{}, Access: access.New(h.st, nil),
		Live: reg, BackupsDir: filepath.Join(t.TempDir(), "backups"),
		Programs: database.Programs{Paths: map[string]string{"pg_dump": program, "psql": program}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reg.Close(t.Context())
		dbs.Close()
	})
	h.own.Databases = dbs
	h.ok("credential create k1 --type ssh_key", "")
	h.ok("connection create web-1 --host w.example.com --user u --credential k1 --host-key-fingerprint "+h.fp, "")
	return h
}

// A server airlockd connects to itself, and the way from one kind to the
// other.
func TestDirectDatabaseServers(t *testing.T) {
	h := databaseHarness(t)
	_, ca := testcert.New(t, time.Now().Add(time.Hour), "db.example.com")
	file := h.file("ca.pem", ca)
	const login = " --engine postgresql --user app --no-password"
	h.fails("dbserver create prod"+login, "", ExitUsage, "--host (or --connection)")
	h.fails("dbserver create prod --connection web-1 --tls plain"+login, "", ExitError, "connection tls")
	h.fails("dbserver create prod --host db --tls maybe"+login, "", ExitError, "tls must be one of")
	h.fails("dbserver create prod --host db --ca-file "+h.file("no.pem", "nothing")+login, "", ExitError, "PEM")
	h.ok("dbserver create prod --host db.example.com --ca-file "+file+login, "")

	is := func(conn, host, tls, ca string) {
		t.Helper()
		if d, err := h.st.GetDatabaseServer("prod"); err != nil || d.Connection != conn || d.Host != host || d.TLS != tls || d.CA != ca {
			t.Errorf("recorded %+v, %v", d, err)
		}
	}
	ca = strings.TrimSpace(ca)
	is("", "db.example.com", store.TLSVerify, ca)
	out := h.ok("dbserver show prod", "")
	for _, want := range []string{"directly", "db.example.com:5432", "verify, by its own CA"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	if out := h.ok("dbserver list", ""); !strings.Contains(out, "directly") {
		t.Errorf("list:\n%s", out)
	}
	h.ok("dbserver update prod --tls unverified", "")
	is("", "db.example.com", store.TLSUnverified, "")
	h.ok("dbserver update prod --tls verify --ca-file "+file, "")
	is("", "db.example.com", store.TLSVerify, ca)
	h.ok("dbserver update prod --ca-file=", "")
	is("", "db.example.com", store.TLSVerify, "")

	h.ok("dbserver update prod --connection web-1 --host 127.0.0.1", "")
	is("web-1", "127.0.0.1", "", "")
	h.fails("dbserver update prod --tls plain", "", ExitError, "inside SSH")
	h.fails("dbserver update prod --direct", "", ExitUsage, "needs --host")
	h.ok("dbserver update prod --direct --host db.example.com --tls plain", "")
	is("", "db.example.com", store.TLSPlain, "")
	h.ok("dbserver update prod --direct --port 5433", "")
	h.fails("dbserver update prod --direct --connection web-1", "", ExitError, "connection direct")
	h.fails("dbserver update prod --compress", "", ExitError, "only MariaDB")
	is("", "db.example.com", store.TLSPlain, "")

	h.ok("dbserver create blog --host db.example.com --engine mariadb --user app --no-password --compress", "")
	if out := h.ok("dbserver show blog", ""); !strings.Contains(out, "compression:") {
		t.Errorf("show:\n%s", out)
	}
	h.ok("dbserver update blog --compress=false", "")
	if d, err := h.st.GetDatabaseServer("blog"); err != nil || d.Compress {
		t.Errorf("still compressed: %+v, %v", d, err)
	}
}

func TestDatabaseServers(t *testing.T) {
	h := databaseHarness(t)
	h.fails("dbserver create dev --connection web-1", "", ExitUsage, "required")
	h.ok("dbserver create dev --connection web-1 --engine postgresql --user app --tag dev --password-stdin", "s3cret-pw\n")
	d, err := h.st.GetDatabaseServer("dev")
	if err != nil || d.PasswordSet.IsZero() || !reflect.DeepEqual(d.Tags, []string{"dev"}) {
		t.Fatalf("created %+v, %v", d, err)
	}
	if out := h.ok("dbserver show dev", ""); !strings.Contains(out, "127.0.0.1:5432") || !strings.Contains(out, "no agent token may use it") ||
		!strings.Contains(out, "no policy is about it") || strings.Contains(out, "s3cret") {
		t.Errorf("show:\n%s", out)
	}
	h.fails("dbserver update dev", "", ExitUsage, "nothing to change")
	h.ok("dbserver update dev --port 5433 --add-tag local", "")
	if d, _ = h.st.GetDatabaseServer("dev"); d.Port != 5433 || len(d.Tags) != 2 || d.PasswordSet.IsZero() {
		t.Errorf("updated %+v", d)
	}
	h.ok("dbserver update dev --read-only", "")
	if d, _ = h.st.GetDatabaseServer("dev"); !d.ReadOnly {
		t.Error("not read-only")
	}
	h.ok("dbserver password dev --remove", "")
	if d, _ = h.st.GetDatabaseServer("dev"); !d.PasswordSet.IsZero() {
		t.Error("the password is still set")
	}
	if out := h.ok("dbserver list", ""); !strings.Contains(out, "dev") {
		t.Errorf("list:\n%s", out)
	}
	// Its databases are asked of the server, which is not there.
	h.fails("database list dev", "", ExitError, "")
	h.fails("database list", "", ExitError, "not every server answered")
	h.fails("database list dev/shop", "", ExitUsage, "database server name")
	h.ok("dbserver delete dev", "")
	h.ok("database list", "")
}

func TestPolicies(t *testing.T) {
	h := databaseHarness(t)
	h.ok("dbserver create test --connection web-1 --engine postgresql --user app --tag test --no-password", "")
	h.fails("policy create personal --deny-table users", "", ExitUsage, "--dbserver")
	h.fails("policy create personal --dbserver-tag test --deny-action fly", "", ExitError, "action")
	out := h.ok("policy create personal --dbserver-tag test --deny-table users --deny-table /^pay_/", "")
	if !strings.Contains(out, "agents may not take tables /^pay_/, users: every database on tag:test") {
		t.Errorf("create:\n%s", out)
	}
	h.fails("policy update personal", "", ExitUsage, "nothing to change")
	h.fails("policy update personal --remove-deny-table orders", "", ExitUsage, "not set")
	out = h.ok("policy update personal --add-database shop --add-deny-action drop --remove-deny-table users", "")
	if !strings.Contains(out, "agents may not drop; agents may not take tables /^pay_/: shop on tag:test") {
		t.Errorf("update:\n%s", out)
	}
	if out := h.ok("policy list", ""); !strings.Contains(out, "personal") || !strings.Contains(out, "/^pay_/") {
		t.Errorf("list:\n%s", out)
	}
	if out := h.ok("database rules test/shop", ""); !strings.Contains(out, "policy personal:") {
		t.Errorf("rules of shop:\n%s", out)
	}
	if out := h.ok("database rules test/other", ""); !strings.Contains(out, "no policy is about it") {
		t.Errorf("rules of another:\n%s", out)
	}
	if out := h.ok("policy create closed --dbserver test --database hr", ""); !strings.Contains(out, "agents may not use hr on test") {
		t.Errorf("a policy that closes:\n%s", out)
	}
	h.ok("policy delete personal", "")
	h.fails("policy show personal", "", ExitNotFound, "not found")
}

func TestTokenGrants(t *testing.T) {
	h := databaseHarness(t)
	h.ok("dbserver create test --connection web-1 --engine postgresql --user app --no-password", "")
	h.ok("dbserver create dev --connection web-1 --engine postgresql --user app --port 5433 --tag dev --no-password", "")
	h.ok("policy create personal --dbserver test --deny-table users", "")
	h.ok("token create ci", "")
	h.fails("token grant ci --action read", "", ExitUsage, "--dbserver")
	h.fails("token grant ci --action fly --dbserver test", "", ExitError, "action")
	h.fails("token grant ci --action write --dbserver test --deny-table orders", "", ExitError, "grant of their own")
	h.ok("token grant ci --action read --dbserver test --deny-table orders", "")
	h.ok("token grant ci --action create,write,drop --dbserver-tag dev --database jr_*", "")
	h.ok("token grant ci --action write --dbserver test", "")
	out := h.ok("token show ci", "")
	if !strings.Contains(out, "read: every database on test; never tables orders") || !strings.Contains(out, "create, drop, write: jr_* on tag:dev") {
		t.Errorf("token show:\n%s", out)
	}
	if out := h.ok("database rules test/shop", ""); !strings.Contains(out, "ci is granted write") {
		t.Errorf("rules of test/shop:\n%s", out)
	}
	if out := h.ok("database rules dev/jr_x", ""); !strings.Contains(out, "write, create, drop") {
		t.Errorf("rules of dev/jr_x:\n%s", out)
	}
	if out := h.ok("database rules dev/shop", ""); !strings.Contains(out, "no agent token may use it") {
		t.Errorf("rules of dev/shop:\n%s", out)
	}
	if out := h.ok("dbserver show dev", ""); !strings.Contains(out, "write, create, drop: jr_*") {
		t.Errorf("show of dev:\n%s", out)
	}
	h.fails("token ungrant ci", "", ExitUsage, "--number")
	h.fails("token ungrant ci --number 4", "", ExitUsage, "no database grant 4")
	h.ok("token ungrant ci --number 1", "")
	if tok, _ := h.st.GetToken("ci"); len(tok.Databases) != 2 || len(tok.Databases[0].DenyTables) != 0 {
		t.Errorf("left %+v", tok.Databases)
	}
	h.ok("token ungrant ci --all", "")
	if tok, _ := h.st.GetToken("ci"); len(tok.Databases) != 0 {
		t.Errorf("left %+v", tok.Databases)
	}
}

func TestJobsAndBackups(t *testing.T) {
	h := databaseHarness(t)
	h.ok("dbserver create dev --connection web-1 --engine postgresql --user app --no-password", "")
	h.fails("database transfer dev/shop", "", ExitUsage, "the one to write")
	h.fails("database transfer dev/shop copy", "", ExitUsage, "write SERVER/DATABASE")
	h.fails("database backup dev/shop --views maybe", "", ExitUsage, "yes or no")
	h.fails("database backup dev/shop --since yesterday", "", ExitUsage, "duration")
	h.fails("database transfer dev/shop dev/shop --dry-run", "", ExitError, "same database")
	h.fails("database drop dev/postgres", "", ExitError, "server's own")
	h.fails("database create dev/template1", "", ExitError, "server's own")
	h.fails("database drop dev", "", ExitUsage, "SERVER/DATABASE")
	h.fails("job show 12", "", ExitUsage, "job ID")
	h.fails("backup restore bak_000000000000", "", ExitUsage, "--to")
	h.fails("backup restore bak_000000000000 --to shop", "", ExitUsage, "SERVER/DATABASE")
	if out := h.ok("job list", ""); !strings.Contains(out, "STATE") {
		t.Errorf("job list:\n%s", out)
	}
	h.ok("backup list", "")
}

// An agent runs the database tools like any other, on no target.
func TestAgentDatabaseTools(t *testing.T) {
	h := databaseHarness(t)
	h.ok("dbserver create dev --connection web-1 --engine postgresql --user app --no-password", "")
	gw := gateway.New(gateway.Config{Store: h.st, Transport: &fake.Transport{}, Databases: h.own.Databases})
	t.Cleanup(gw.Close)
	mux := http.NewServeMux()
	mux.Handle("/mcp", gw.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	_, secret, err := h.st.CreateToken(store.Token{Name: "ci", Kind: store.TokenAgent, Databases: []store.DatabaseGrant{
		{Servers: store.Scope{All: true}, Databases: []string{"shop"}, Actions: []string{store.DBBackup}}}})
	if err != nil {
		t.Fatal(err)
	}
	h.ok("token save ci --server "+srv.URL+" --token-stdin", secret+"\n")

	if out := h.ok("tool list --token-name ci", ""); !strings.Contains(out, "db_backup") {
		t.Errorf("tool list:\n%s", out)
	}
	out := h.ok("tool show db_backup --token-name ci", "")
	if !strings.Contains(out, "airlock tool run db_backup -- --database DATABASE [options]") || strings.Contains(out, "Targets:") {
		t.Errorf("tool show:\n%s", out)
	}
	if out := h.ok("tool run db_list --token-name ci", ""); !strings.Contains(out, `"server": "dev"`) {
		t.Errorf("db_list:\n%s", out)
	}
	h.fails("tool run db_list --token-name ci --target web-1", "", ExitUsage, "takes no --target")
	h.fails("tool run db_backup --token-name ci --dry-run -- --database dev/shop --exclude users --exclude pay_*", "", ExitError, "target_unavailable")
}

func TestParseWhen(t *testing.T) {
	got, err := parseWhen("since", "30d")
	if ago := time.Since(got); err != nil || ago < 30*24*time.Hour-time.Minute || ago > 30*24*time.Hour+time.Minute {
		t.Errorf("30d: %v, %v", got, err)
	}
	got, err = parseWhen("since", "2026-01-02T15:04:05Z")
	if err != nil || !got.Equal(time.Date(2026, 1, 2, 15, 4, 5, 0, time.UTC)) {
		t.Errorf("RFC 3339: %v, %v", got, err)
	}
	if _, err := parseWhen("since", "-3d"); err == nil {
		t.Error("a time to come was taken")
	}
}
