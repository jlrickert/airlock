package owner

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func testServer(t *testing.T, e *env) store.DatabaseServer {
	t.Helper()
	if _, err := e.Store.CreateConnection(store.Connection{Name: "web-1", Host: "h", User: "u", Credential: "db"}); err != nil {
		t.Fatal(err)
	}
	return store.DatabaseServer{Name: "test", Connection: "web-1", Engine: store.EnginePostgreSQL, User: "app", Tags: []string{"data"}}
}

func TestDatabaseServerChanges(t *testing.T) {
	e := setup(t)
	d := testServer(t, e)

	// A password that cannot be sealed saves nothing.
	e.Vault.Set(nil)
	if _, err := e.CreateDatabaseServer(viaAPI, d, []byte("pw")); Code(err) != wire.CodeSealed {
		t.Fatalf("sealed: %v", err)
	}
	if err := e.Unlock(t.Context(), viaAdmin, []byte(e.secret)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.CreateDatabaseServer(viaAPI, d, []byte("two\nlines\x00")); Code(err) != wire.CodeInvalid {
		t.Fatalf("a password with a NUL: %v", err)
	}
	if _, err := e.Store.GetDatabaseServer("test"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a failed create left a record: %v", err)
	}

	got, err := e.CreateDatabaseServer(viaAPI, d, []byte("s3cret-pw"))
	if err != nil || got.PasswordSet.IsZero() {
		t.Fatalf("create: %+v, %v", got, err)
	}
	if _, err := e.UpdateDatabaseServer(viaAPI, "test", func(d *store.DatabaseServer) error { d.Tags = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	recs := e.records(DatabaseServerUpdate)
	if len(recs) != 1 || recs[0].Str(audit.KeySubject) != "test" {
		t.Fatalf("update records %+v", recs)
	}
	if got, err = e.SetDatabasePassword(viaAPI, "test", nil); err != nil || !got.PasswordSet.IsZero() {
		t.Fatalf("password removed: %+v, %v", got, err)
	}
	if err := e.DeleteDatabaseServer(viaAPI, "test"); err != nil {
		t.Fatal(err)
	}
	if len(e.records(DatabaseServerCreate)) != 1 || len(e.records(DatabaseServerPassword)) != 1 || len(e.records(DatabaseServerDelete)) != 1 {
		t.Error("a change was not recorded")
	}
	all, _ := e.ring.Read(0, audit.Filter{}, 100)
	for _, r := range all {
		if strings.Contains(fmt.Sprint(r.Attrs), "s3cret-pw") {
			t.Errorf("the password is in record %+v", r)
		}
	}
}

// What a policy kept from agents before a change is in the audit log.
func TestDatabasePolicyChanges(t *testing.T) {
	e := setup(t)
	p := store.DatabasePolicy{Name: "personal", Servers: store.Scope{All: true}, DenyTables: []string{"users"}}
	if _, err := e.CreateDatabasePolicy(viaAPI, p); err != nil {
		t.Fatal(err)
	}
	if _, err := e.UpdateDatabasePolicy(viaAPI, "personal", func(p *store.DatabasePolicy) error { p.DenyTables = []string{"cards"}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteDatabasePolicy(viaAPI, "personal"); err != nil {
		t.Fatal(err)
	}
	if err := e.DeleteDatabasePolicy(viaAPI, "personal"); Code(err) != wire.CodeNotFound {
		t.Errorf("deleted twice: %v", err)
	}
	for typ, was := range map[string]string{DatabasePolicyUpdate: "users", DatabasePolicyDelete: "cards"} {
		recs := e.records(typ)
		if len(recs) != 1 || recs[0].Str(audit.KeySubject) != "personal" || !strings.Contains(fmt.Sprint(recs[0].Attrs["was_deny_tables"]), was) {
			t.Errorf("%s: %+v", typ, recs)
		}
	}
	if len(e.records(DatabasePolicyCreate)) != 1 {
		t.Error("creating it was not recorded")
	}
}

func TestDatabaseRules(t *testing.T) {
	e := setup(t)
	if _, err := e.CreateDatabaseServer(viaAPI, testServer(t, e), nil); err != nil {
		t.Fatal(err)
	}
	everything := store.Scope{All: true}
	for _, p := range []store.DatabasePolicy{
		{Name: "personal", Servers: store.Scope{Tags: []string{"data"}}, Databases: []string{"shop"}, DenyTables: []string{"users"}},
		{Name: "elsewhere", Servers: store.Scope{Names: []string{"prod"}}},
	} {
		if _, err := e.CreateDatabasePolicy(viaAPI, p); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []store.Token{
		{Name: "none", Connections: everything, Tools: everything},
		{Name: "worker", Databases: []store.DatabaseGrant{
			{Servers: everything, Databases: []string{"shop", "jr_*"}, Actions: []string{store.DBWrite, store.DBRead}}}},
	} {
		if _, _, err := e.CreateToken(viaAPI, tok); err != nil {
			t.Fatal(err)
		}
	}
	for ref, want := range map[store.DatabaseRef]struct {
		policies int
		uses     []wire.DatabaseUse
	}{
		{Server: "test"}: {1, []wire.DatabaseUse{{Token: "worker", Limited: true, Offers: []wire.DatabaseOffer{
			{Actions: []string{store.DBRead}, Databases: []string{"jr_*", "shop"}}, {Actions: []string{store.DBWrite}, Databases: []string{"jr_*"}}}}}},
		{Server: "test", Name: "shop"}: {1, []wire.DatabaseUse{{Token: "worker", Actions: []string{store.DBRead}, Refused: []string{store.DBWrite}, Limited: true}}},
		{Server: "test", Name: "jr_1"}: {0, []wire.DatabaseUse{{Token: "worker", Actions: []string{store.DBRead, store.DBWrite}}}},
		{Server: "test", Name: "crm"}:  {0, []wire.DatabaseUse{}},
	} {
		got, err := e.DatabaseRules(ref)
		if err != nil || len(got.Policies) != want.policies || !reflect.DeepEqual(got.Uses, want.uses) {
			t.Errorf("%s: %+v, %v", ref, got, err)
		}
	}

	// A policy that only says what may not be done keeps nothing back.
	if _, err := e.UpdateDatabasePolicy(viaAPI, "personal", func(p *store.DatabasePolicy) error {
		p.DenyTables, p.DenyActions = nil, []string{store.DBDrop}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got, err := e.DatabaseRules(store.DatabaseRef{Server: "test"}); err != nil || len(got.Uses) != 1 || got.Uses[0].Limited {
		t.Errorf("no drops: %+v, %v", got, err)
	}
	if _, err := e.DatabaseRules(store.DatabaseRef{Server: "nope"}); Code(err) != wire.CodeNotFound {
		t.Fatalf("unknown: %v", err)
	}
	if _, err := e.DatabaseRules(store.DatabaseRef{Server: "test", Name: "postgres"}); Code(err) != wire.CodeInvalid {
		t.Fatalf("the server's own: %v", err)
	}
}

func TestDatabaseCodes(t *testing.T) {
	for err, want := range map[error]string{
		database.ErrNoJob: wire.CodeNotFound, database.ErrBusy: wire.CodeBusy, database.ErrNoRoom: wire.CodeInvalid,
		errNoDatabases: wire.CodeNotFound,
	} {
		if got := Code(err); got != want {
			t.Errorf("Code(%v) = %q, want %q", err, got, want)
		}
	}
	if Code((&Service{}).NeedDatabases()) != wire.CodeNotFound {
		t.Error("a gateway without databases takes requests for them")
	}
}
