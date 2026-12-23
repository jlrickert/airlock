package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// databaseEnv is setup with databases, whose servers cannot be reached,
// and a connection to put them on.
func databaseEnv(t *testing.T) (*env, *Server) {
	t.Helper()
	e := setup(t)
	log := audit.NewLog(slog.NewJSONHandler(io.Discard, nil))
	reg := live.New(live.Config{Store: e.st})
	dbs, err := database.New(database.Config{Store: e.st, Vault: e.vs, Transport: e.tr, Access: access.New(e.st, nil), Live: reg,
		Audit: log, BackupsDir: filepath.Join(t.TempDir(), "backups")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = reg.Close(t.Context())
		dbs.Close()
	})
	s := &Server{Owner: &owner.Service{Store: e.st, Vault: e.vs, Transport: e.tr, Databases: dbs, Audit: log}}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	e.srv = srv
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "key", Kind: store.CredentialPassword, User: "u", Password: "pw"}, http.StatusCreated, nil)
	e.do("POST", "/connections", store.Connection{Name: "web-1", Host: "h", User: "u", Credential: "key"}, http.StatusCreated, nil)
	return e, s
}

const serverJSON = `{"name":"test","connection":"web-1","engine":"postgresql","user":"app","password":"s3cret-pw"}`

func TestDatabasesFlow(t *testing.T) {
	e, _ := databaseEnv(t)
	var d store.DatabaseServer
	e.do("POST", "/dbservers", serverJSON, http.StatusCreated, &d)
	if d.PasswordSet.IsZero() || d.Port != 5432 {
		t.Fatalf("created %+v", d)
	}
	e.do("POST", "/dbservers", serverJSON, http.StatusConflict, nil)
	d.Tags = []string{"prod"}
	e.do("PUT", "/dbservers/test", d, http.StatusOK, &d)
	if len(d.Tags) != 1 || d.PasswordSet.IsZero() {
		t.Fatalf("updated %+v", d)
	}
	e.do("PUT", "/dbservers/test/password", `{"password":"another"}`, http.StatusOK, nil)
	var list []store.DatabaseServer
	if e.do("GET", "/dbservers", nil, http.StatusOK, &list); len(list) != 1 {
		t.Fatalf("list %+v", list)
	}
	const policy = `{"name":"personal","servers":{"tags":["prod"]},"deny_tables":["users"]}`
	var p store.DatabasePolicy
	e.do("POST", "/dbpolicies", policy, http.StatusCreated, &p)
	e.do("POST", "/dbpolicies", policy, http.StatusConflict, nil)
	p.DenyTables = append(p.DenyTables, "cards")
	e.do("PUT", "/dbpolicies/personal", p, http.StatusOK, &p)
	var policies []store.DatabasePolicy
	if e.do("GET", "/dbpolicies", nil, http.StatusOK, &policies); len(policies) != 1 || len(p.DenyTables) != 2 {
		t.Fatalf("policies %+v, updated %+v", policies, p)
	}
	e.do("GET", "/dbpolicies/nope", nil, http.StatusNotFound, nil)
	for _, path := range []string{"/dbservers/test/rules", "/databases/rules?database=test/a%2Fb"} {
		var rules wire.DatabaseRules
		if e.do("GET", path, nil, http.StatusOK, &rules); rules.Uses == nil || len(rules.Uses) != 0 || len(rules.Policies) != 1 {
			t.Fatalf("%s: %#v", path, rules)
		}
	}
	e.do("DELETE", "/dbpolicies/personal", nil, http.StatusNoContent, nil)

	// An agent token is not for this API.
	e.doAs(e.agent, "GET", "/dbservers", nil, http.StatusUnauthorized, nil)

	// The server cannot be reached.
	e.do("POST", "/dbservers/test/test", nil, http.StatusBadGateway, nil)
	e.do("GET", "/databases/contents?database=test/shop", nil, http.StatusBadGateway, nil)
	e.do("GET", "/databases/contents?database=nope/shop", nil, http.StatusNotFound, nil)
	e.do("GET", "/databases/contents?database=shop", nil, http.StatusBadRequest, nil)
	e.do("GET", "/dbservers/test/databases", nil, http.StatusBadGateway, nil)
	e.do("GET", "/dbservers/nope/databases", nil, http.StatusNotFound, nil)
	e.do("POST", "/databases", `{"database":"test/new"}`, http.StatusBadGateway, nil)
	e.do("POST", "/databases", `{"database":"nope/new"}`, http.StatusNotFound, nil)
	e.do("POST", "/databases", `{"database":"test/postgres"}`, http.StatusBadRequest, nil)
	e.do("POST", "/jobs/drop/plan", `{"database":"test/shop","no_recovery":true}`, http.StatusBadGateway, nil)
	e.do("POST", "/jobs/backup/plan", `{"database":"test/shop"}`, http.StatusBadGateway, nil)
	e.do("POST", "/jobs/transfer", `{"from":"test/shop","to":"test/shop"}`, http.StatusBadRequest, nil)
	e.do("POST", "/jobs/vacuum", `{}`, http.StatusNotFound, nil)

	var jobs []wire.DatabaseJob
	if e.do("GET", "/jobs", nil, http.StatusOK, &jobs); jobs == nil || len(jobs) != 0 {
		t.Fatalf("jobs %#v", jobs)
	}
	e.do("GET", "/jobs/job_000000000000", nil, http.StatusNotFound, nil)
	e.do("DELETE", "/jobs/job_000000000000", nil, http.StatusNotFound, nil)
	var backups wire.BackupList
	if e.do("GET", "/backups", nil, http.StatusOK, &backups); backups.Max == 0 {
		t.Fatalf("backups %+v", backups)
	}
	e.do("GET", "/backups/bak_000000000000", nil, http.StatusNotFound, nil)
	e.do("DELETE", "/backups/..%2f..%2fairlock.db", nil, http.StatusNotFound, nil)

	e.do("DELETE", "/connections/web-1", nil, http.StatusConflict, nil)
	e.do("DELETE", "/dbservers/test", nil, http.StatusNoContent, nil)
}

// What only looks, or only stops something, runs without approval; what
// moves data, or changes a record, waits for it.
func TestDatabaseApproval(t *testing.T) {
	e, s := databaseEnv(t)
	e.do("POST", "/dbservers", serverJSON, http.StatusCreated, nil)
	s.Approvals, s.WebURL = &approval.Queue{}, "https://gui.example.com"
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	e.srv = srv
	if err := e.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path, body string
		want               int
	}{
		{"POST", "/dbservers/test/test", "", http.StatusBadGateway},
		{"POST", "/jobs/backup/plan", `{"database":"test/shop"}`, http.StatusBadGateway},
		{"DELETE", "/jobs/job_000000000000", "", http.StatusNotFound},
		{"POST", "/jobs/backup", `{"database":"test/shop"}`, http.StatusAccepted},
		{"POST", "/jobs/transfer", `{"from":"test/shop","to":"test/b"}`, http.StatusAccepted},
		{"DELETE", "/backups/bak_000000000000", "", http.StatusAccepted},
		{"DELETE", "/dbservers/test", "", http.StatusAccepted},
		{"POST", "/databases", `{"database":"test/new"}`, http.StatusAccepted},
		{"POST", "/jobs/drop", `{"database":"test/shop"}`, http.StatusAccepted},
		{"POST", "/dbpolicies", `{"name":"p","servers":{"all":true}}`, http.StatusAccepted},
		{"DELETE", "/dbpolicies/p", "", http.StatusAccepted},
	} {
		e.do(c.method, c.path, c.body, c.want, nil)
	}
}

func TestDatabasesOff(t *testing.T) {
	e := setup(t)
	e.do("GET", "/jobs", nil, http.StatusNotFound, nil)
	e.do("GET", "/backups", nil, http.StatusNotFound, nil)
}
