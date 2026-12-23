package database

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/testcert"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// fixture is a Service over one server, db on web-1, with a policy that
// keeps the users table of its database shop from agents.
type fixture struct {
	*Service
	st    *store.Store
	tr    *fake.Transport
	owner access.Principal
	live  *live.Registry
	ring  *audit.Ring
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "airlock.db"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	must(t, err)
	vs := &vault.State{}
	vs.Set(k)
	_, err = st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialPassword, User: "u"}, []byte("pw"), k, false)
	must(t, err)
	_, err = st.CreateConnection(store.Connection{Name: "web-1", Host: "h", User: "u", Credential: "key"})
	must(t, err)
	_, err = st.CreateDatabaseServer(store.DatabaseServer{Name: "db", Connection: "web-1", Engine: store.EnginePostgreSQL, User: "app"})
	must(t, err)
	_, err = st.CreateDatabasePolicy(store.DatabasePolicy{Name: "personal", Servers: store.Scope{All: true},
		Databases: []string{"shop"}, DenyTables: []string{"users"}})
	must(t, err)
	_, err = st.SetDatabasePassword("db", []byte("s3cret-pw"), k)
	must(t, err)
	f := &fixture{st: st, tr: &fake.Transport{},
		owner: access.Principal{Actor: audit.Actor{Name: "laptop", Kind: access.KindOwner}}}
	f.live = live.New(live.Config{Store: st})
	f.ring = audit.NewRing(100)
	f.Service, err = New(Config{Store: st, Vault: vs, Transport: f.tr, Access: access.New(st, nil), Live: f.live,
		Audit: audit.NewLog(f.ring.Handler(slog.DiscardHandler)), BackupsDir: filepath.Join(dir, "backups"), MaxJobs: 2})
	must(t, err)
	t.Cleanup(func() {
		_ = f.live.Close(context.Background())
		f.Close()
	})
	return f
}

// agent makes a token with grants and returns it as a principal.
func (f *fixture) agent(t *testing.T, name string, grants ...store.DatabaseGrant) access.Principal {
	t.Helper()
	_, secret, err := f.st.CreateToken(store.Token{Name: name, Kind: store.TokenAgent, Databases: grants})
	must(t, err)
	p, err := f.cfg.Access.Agent(secret, "192.0.2.1", access.EndpointMCP)
	must(t, err)
	return p
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// What the connector hands out is a private socket, and nothing about the
// server or its login.
func TestConnect(t *testing.T) {
	f := newFixture(t)
	server, far := net.Pipe()
	defer far.Close()
	var port int
	f.tr.TunnelFunc = func(_ context.Context, _ store.Connection, p int) (net.Conn, error) {
		port = p
		return server, nil
	}
	_, db, err := f.use(f.owner, "db/shop", "")
	must(t, err)
	c := &connector{store: f.st, vault: f.cfg.Vault, dial: f.tr, dbs: map[string]access.Database{"db/shop": db}}
	to := target(db)
	if to.Credential != nil {
		t.Error("the target carries a password")
	}
	l, err := c.Connect(t.Context(), to, engine.Need{Database: "shop", Tools: true, ToolSocket: ".s.PGSQL.5432"})
	must(t, err)
	if port != 5432 {
		t.Errorf("dialed port %d", port)
	}
	tools := l.Tools()
	if filepath.Base(tools.Socket) != ".s.PGSQL.5432" || tools.Login != (engine.Login{User: "app", Preauthenticated: true}) {
		t.Errorf("tools %+v", tools)
	}
	for path, mode := range map[string]os.FileMode{tools.Socket: 0o600, filepath.Dir(tools.Socket): 0o700} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s: %v, %v", path, fi.Mode(), err)
		}
	}
	must(t, l.Close())
	if _, err := os.Stat(filepath.Dir(tools.Socket)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket's directory is still there: %v", err)
	}
	// The connection that was never used is closed too.
	if _, err := far.Read(make([]byte, 1)); err == nil {
		t.Error("the server's connection is still open")
	}

	// Not part of the operation, unreachable, and sealed.
	if _, err := c.Connect(t.Context(), engine.Target{Name: "crm"}, engine.Need{}); err == nil {
		t.Error("connected to a database of no operation")
	}
	f.tr.TunnelFunc = nil
	if _, err := c.Connect(t.Context(), to, engine.Need{Database: "shop"}); !errors.Is(err, transport.ErrTunnel) {
		t.Errorf("unreachable: %v", err)
	}
	f.cfg.Vault.Set(nil)
	if _, err := c.Connect(t.Context(), to, engine.Need{Database: "shop"}); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
}

// A server with no connection is reached from here, with the TLS its record
// asks for.
func TestConnectDirectly(t *testing.T) {
	good, ca := testcert.New(t, time.Now().Add(time.Hour), "localhost")
	other, otherCA := testcert.New(t, time.Now().Add(time.Hour), "db.example.com")
	old, oldCA := testcert.New(t, time.Now().Add(-time.Hour), "localhost")
	for name, c := range map[string]struct {
		cert    *tls.Certificate
		tls, ca string
		refused string // or empty, when it logs in
		secure  bool
	}{
		"its CA":           {cert: &good, ca: ca, secure: true},
		"a public CA":      {cert: &good, refused: "failed to verify certificate"},
		"another CA":       {cert: &good, ca: otherCA, refused: "failed to verify certificate"},
		"another name":     {cert: &other, ca: otherCA, refused: "valid for db.example.com, not localhost"},
		"expired":          {cert: &old, ca: oldCA, refused: "expired"},
		"no TLS":           {refused: "no TLS"},
		"unverified":       {cert: &other, tls: store.TLSUnverified, secure: true},
		"unverified, none": {tls: store.TLSUnverified, refused: "no TLS"},
		"plain":            {cert: &good, tls: store.TLSPlain},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.tr.TunnelFunc = func(context.Context, store.Connection, int) (net.Conn, error) {
				t.Error("it went over SSH")
				return nil, transport.ErrTunnel
			}
			port, logins := testcert.PostgreSQL(t, c.cert)
			_, err := f.st.UpdateDatabaseServer("db", func(d *store.DatabaseServer) error {
				d.Connection, d.Host, d.Port, d.TLS, d.CA = "", "localhost", port, c.tls, c.ca
				return nil
			})
			must(t, err)
			_, db, err := f.use(f.owner, "db/shop", "")
			must(t, err)
			cn := &connector{store: f.st, vault: f.cfg.Vault, dial: f.tr, dbs: map[string]access.Database{"db/shop": db}}
			l, err := cn.Connect(t.Context(), target(db), engine.Need{Database: "shop"})
			must(t, err)
			defer func() { must(t, l.Close()) }()

			client, err := l.Dial(t.Context())
			must(t, err)
			defer func() { _ = client.Close() }()
			_, err = client.Write([]byte("\x00\x00\x00\x12\x00\x03\x00\x00user\x00app\x00\x00"))
			must(t, err)
			var kind [1]byte
			_, err = io.ReadFull(client, kind[:])
			must(t, err)
			if c.refused != "" {
				// The client hears of it first.
				for until := time.Now().Add(5 * time.Second); l.Diagnostic() == "" && time.Now().Before(until); {
					time.Sleep(5 * time.Millisecond)
				}
				if kind[0] != 'E' || !regexp.MustCompile(c.refused).MatchString(l.Diagnostic()) {
					t.Errorf("answered %q, because: %s", kind, l.Diagnostic())
				}
				if len(logins) > 0 {
					t.Error("the login was sent all the same")
				}
				return
			}
			if kind[0] != 'R' {
				t.Fatalf("not logged in: %s", l.Diagnostic())
			}
			if secure := <-logins; secure != c.secure {
				t.Errorf("over TLS: %v", secure)
			}
		})
	}

	// Nothing there.
	f := newFixture(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	must(t, ln.Close())
	_, err = f.st.UpdateDatabaseServer("db", func(d *store.DatabaseServer) error {
		d.Connection, d.Host, d.Port = "", "127.0.0.1", ln.Addr().(*net.TCPAddr).Port
		return nil
	})
	must(t, err)
	if _, err := f.Test(t.Context(), f.owner, "db"); !errors.Is(err, transport.ErrUnreachable) || !strings.Contains(err.Error(), "refused") {
		t.Errorf("nothing listens: %v", err)
	}
}

func TestRefusedBeforeConnecting(t *testing.T) {
	f := newFixture(t)
	_, err := f.Inspect(t.Context(), f.agent(t, "outsider"), "db/shop")
	if !errors.Is(err, access.ErrScope) {
		t.Errorf("no grant: %v", err)
	}
	reader := f.agent(t, "reader", store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead}})
	if _, err := f.Test(t.Context(), reader, "db"); err == nil || !bytes.Contains([]byte(err.Error()), []byte("only the owner")) {
		t.Errorf("an agent tested a login: %v", err)
	}
	for _, name := range []string{"shop", "db/", ""} {
		if _, err := f.Inspect(t.Context(), f.owner, name); !errors.Is(err, ErrRequest) {
			t.Errorf("%q: %v", name, err)
		}
	}
	// A database is made and dropped only by who may do each.
	if err := f.Create(t.Context(), reader, "db/new"); !errors.Is(err, access.ErrScope) {
		t.Errorf("creating: %v", err)
	}
	if _, err := f.Drop(t.Context(), reader, wire.DatabaseDrop{Database: "db/new"}); !errors.Is(err, access.ErrScope) {
		t.Errorf("dropping: %v", err)
	}
	dropper := f.agent(t, "dropper", store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBDrop}})
	if _, err := f.Drop(t.Context(), dropper, wire.DatabaseDrop{Database: "db/shop"}); !errors.Is(err, access.ErrScope) {
		t.Errorf("dropping what holds a denied table: %v", err)
	}
	if _, err := f.Drop(t.Context(), dropper, wire.DatabaseDrop{Database: "db/new", NoRecovery: true}); !errors.Is(err, ErrRequest) {
		t.Errorf("an agent dropping without a backup: %v", err)
	}
	if err := f.Create(t.Context(), f.owner, "db/postgres"); !errors.Is(err, access.ErrNoDest) {
		t.Errorf("the server's own database: %v", err)
	}
	if n := len(f.tr.Calls()); n != 0 {
		t.Errorf("%d calls to the server", n)
	}
}
