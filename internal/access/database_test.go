package access

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

func TestDatabase(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	ok := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialPassword, User: "u"}, []byte("pw"), k, false)
	ok(err)
	_, err = st.CreateConnection(store.Connection{Name: "web-1", Host: "h", User: "u", Credential: "key"})
	ok(err)
	server := func(name, engine string, port int, tags ...string) {
		t.Helper()
		_, err := st.CreateDatabaseServer(store.DatabaseServer{Name: name, Connection: "web-1", Engine: engine, Port: port, User: "app", Tags: tags})
		ok(err)
	}
	server("test", store.EnginePostgreSQL, 0)
	_, err = st.CreateDatabasePolicy(store.DatabasePolicy{Name: "personal", Servers: store.Scope{Names: []string{"test"}},
		Databases: []string{"shop"}, DenyTables: []string{"users"}})
	ok(err)
	_, secret, err := st.CreateToken(store.Token{Name: "agent", Kind: store.TokenAgent, Databases: []store.DatabaseGrant{
		{Servers: store.Scope{Names: []string{"test"}}, Databases: []string{"shop*"}, Actions: []string{store.DBRead, store.DBWrite}}}})
	ok(err)

	a := New(st, nil)
	agent, err := a.Agent(secret, "192.0.2.1", EndpointMCP)
	ok(err)
	refused := func(err, kind error) {
		t.Helper()
		if !errors.Is(err, kind) {
			t.Errorf("got %v, want %v", err, kind)
		}
	}
	on := func(server, name string) store.DatabaseRef { return store.DatabaseRef{Server: server, Name: name} }
	reading := func() Principal {
		t.Helper()
		who, db, err := a.Database(agent, on("test", "shop"), store.DBRead)
		ok(err)
		if !db.Held || !db.Rules.Any() || db.Conn.Name != "web-1" || db.Ref().String() != "test/shop" || !who.Valid() {
			t.Fatalf("db %+v, check %v", db, who.Check())
		}
		return who
	}
	who := reading()

	for name, c := range map[string]struct {
		ref    store.DatabaseRef
		action string
		want   error
	}{
		"no such server":     {on("nope", "shop"), store.DBRead, ErrNoDest},
		"tables kept back":   {on("test", "shop"), store.DBWrite, ErrScope},
		"another name":       {on("test", "crm"), "", ErrScope},
		"not granted":        {on("test", "shop"), store.DBDrop, ErrScope},
		"the server's own":   {on("test", "postgres"), store.DBRead, ErrNoDest},
		"a write to nothing": {on("test", ""), store.DBWrite, ErrNoDest},
	} {
		if _, _, err := a.Database(agent, c.ref, c.action); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	_, _, err = a.Database(agent, on("test", "shop_copy"), store.DBWrite)
	ok(err)

	// The server alone tells which of its databases the token may use.
	_, srv, err := a.Database(agent, on("test", ""), "")
	ok(err)
	if !srv.On("shop").Access.Sees() || !srv.On("shop").Access.Limited() || srv.On("crm").Access.Sees() {
		t.Errorf("on the server: %+v", srv)
	}

	// The owner is held to no table, and told what policies deny.
	owner := Principal{Actor: audit.Actor{Name: "laptop", Kind: KindOwner}}
	_, db, err := a.Database(owner, on("test", "shop"), store.DBWrite)
	ok(err)
	if db.Held || db.Rules.Any() || len(db.Denied()) != 1 {
		t.Errorf("the owner has rules: %+v", db)
	}
	_, _, err = a.Database(owner, on("test", "template1"), "")
	refused(err, ErrNoDest)
	_, _, err = a.Database(Principal{Actor: audit.Actor{Kind: KindSSHKey}}, on("test", "shop"), "")
	refused(err, ErrScope)
	_, _, err = a.Database(Principal{Actor: audit.Actor{Kind: KindOwner}, grant: &grant{}}, on("test", "shop"), "")
	refused(err, ErrScope)

	// A move that has begun ends when what it was allowed changes, and not
	// for anything else.
	change := func(fn func(*store.DatabaseServer)) {
		t.Helper()
		_, err := st.UpdateDatabaseServer("test", func(d *store.DatabaseServer) error { fn(d); return nil })
		ok(err)
	}
	deny := func(tables ...string) {
		t.Helper()
		_, err := st.UpdateDatabasePolicy("personal", func(p *store.DatabasePolicy) error { p.DenyTables = tables; return nil })
		ok(err)
	}
	change(func(d *store.DatabaseServer) { d.Description = "the test server" })
	_, err = st.CreateDatabasePolicy(store.DatabasePolicy{Name: "crm", Servers: store.Scope{All: true}, Databases: []string{"crm"}})
	ok(err)
	ok(who.Check())
	deny("users", "payments")
	refused(who.Check(), ErrGone)
	who = reading()
	change(func(d *store.DatabaseServer) { d.Port = 5433 })
	refused(who.Check(), ErrGone)
	who = reading()
	change(func(d *store.DatabaseServer) { d.ReadOnly = true })
	ok(who.Check())
	for _, action := range []string{store.DBWrite, store.DBCreate, store.DBDrop} {
		_, _, err = a.Database(owner, on("test", "shop"), action)
		refused(err, ErrNoDest)
	}
	ok(st.RevokeToken("agent"))
	refused(who.Check(), ErrGone)
}
