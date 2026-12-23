package store

import (
	"bytes"
	"encoding/pem"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/testcert"
)

func shopServer(name string) DatabaseServer {
	return DatabaseServer{Name: name, Connection: "web-1", Engine: EnginePostgreSQL, User: "app"}
}

func TestDatabaseServers(t *testing.T) {
	s := open(t)
	k := fixture(t, s)
	d := must[DatabaseServer](t)(s.CreateDatabaseServer(shopServer("prod")))
	if d.ID == "" || d.Host != "127.0.0.1" || d.Port != 5432 {
		t.Fatalf("defaults: %+v", d)
	}
	if _, err := s.CreateDatabaseServer(shopServer("prod")); !errors.Is(err, ErrExists) {
		t.Errorf("twice: %v", err)
	}

	for what, change := range map[string]func(*DatabaseServer){
		"engine":          func(d *DatabaseServer) { d.Engine = "sqlite" },
		"port":            func(d *DatabaseServer) { d.Port = 70000 },
		"host":            func(d *DatabaseServer) { d.Host = "a b" },
		"tls over ssh":    func(d *DatabaseServer) { d.TLS = TLSVerify },
		"ca over ssh":     func(d *DatabaseServer) { d.CA = testCA(t) },
		"direct, no host": func(d *DatabaseServer) { d.Connection = "" },
		"pg compressed":   func(d *DatabaseServer) { d.Compress = true },
		"tls mode":        func(d *DatabaseServer) { d.Connection, d.Host, d.TLS = "", "db", "maybe" },
		"unused ca":       func(d *DatabaseServer) { d.Connection, d.Host, d.TLS, d.CA = "", "db", TLSPlain, testCA(t) },
		"ca, not pem":     func(d *DatabaseServer) { d.Connection, d.Host, d.CA = "", "db", testCA(t)+"\nand so on" },
		"ca with a key": func(d *DatabaseServer) {
			d.Connection, d.Host = "", "db"
			d.CA = testCA(t) + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("k")}))
		},
		"no user": func(d *DatabaseServer) { d.User = "" },
	} {
		bad := shopServer("bad")
		change(&bad)
		if _, err := s.CreateDatabaseServer(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	bad := shopServer("bad")
	bad.Connection = "nowhere"
	if _, err := s.CreateDatabaseServer(bad); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such connection: %v", err)
	}

	// The password is sealed, stays through an update, and is bound to the
	// server it was set on.
	const canary = "db-password-canary"
	d = must[DatabaseServer](t)(s.SetDatabasePassword("prod", []byte(canary), k))
	if d.PasswordSet.IsZero() {
		t.Error("password_set is not kept")
	}
	d = must[DatabaseServer](t)(s.UpdateDatabaseServer("prod", func(d *DatabaseServer) error {
		d.ID, d.Tags = "forged", []string{"prod"}
		return nil
	}))
	if d.ID == "forged" || d.PasswordSet.IsZero() || !slices.Equal(d.Tags, []string{"prod"}) {
		t.Errorf("update: %+v", d)
	}
	if got := must[[]byte](t)(s.DatabasePassword(d, k)); string(got) != canary {
		t.Errorf("opened %q", got)
	}
	if b, _ := os.ReadFile(s.db.Path()); bytes.Contains(b, []byte(canary)) {
		t.Error("the state file holds the password in clear")
	}
	if _, err := s.CreateDatabaseServer(shopServer("again")); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "prod") {
		t.Errorf("a second record of one server: %v", err)
	}
	another := shopServer("other")
	another.Port = 5433
	other := must[DatabaseServer](t)(s.CreateDatabaseServer(another))
	_ = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabasePasswords)
		return b.Put([]byte(other.ID), b.Get([]byte(d.ID)))
	})
	if _, err := s.DatabasePassword(other, k); err == nil {
		t.Error("a password moved to another server opened")
	}

	if err := s.DeleteConnection("web-1"); !errors.Is(err, ErrInUse) {
		t.Errorf("deleting a connection with database servers: %v", err)
	}
	if err := s.DeleteDatabaseServer("prod"); err != nil {
		t.Fatal(err)
	}
	again := must[DatabaseServer](t)(s.CreateDatabaseServer(shopServer("prod")))
	if again.ID == d.ID || len(must[[]byte](t)(s.DatabasePassword(again, k))) != 0 {
		t.Error("a server recorded again took over the old one's ID or password")
	}
}

// testCA is a certificate, as PEM.
func testCA(t *testing.T) string {
	t.Helper()
	_, ca := testcert.New(t, time.Now().Add(time.Hour), "db")
	return ca
}

// A server airlockd connects to itself has no connection, and is the same
// one as a record of it behind a connection.
func TestDirectDatabaseServers(t *testing.T) {
	s := open(t)
	fixture(t, s)
	host := must[Connection](t)(s.GetConnection("web-1")).Host
	at := func(name, conn, host string) DatabaseServer {
		return DatabaseServer{Name: name, Connection: conn, Host: host, Engine: EnginePostgreSQL, User: "app"}
	}
	d := must[DatabaseServer](t)(s.CreateDatabaseServer(at("direct", "", "db.example.com")))
	if !d.Direct() || d.TLS != TLSVerify || d.Port != 5432 {
		t.Errorf("defaults: %+v", d)
	}
	if _, err := s.CreateDatabaseServer(at("again", "web-1", "DB.example.com")); !errors.Is(err, ErrInvalid) {
		t.Errorf("the same host through a connection: %v", err)
	}
	must[DatabaseServer](t)(s.CreateDatabaseServer(at("near", "web-1", "")))
	if _, err := s.CreateDatabaseServer(at("again", "", host)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a connection's own machine, directly: %v", err)
	}
	must[DatabaseServer](t)(s.CreateDatabaseServer(at("here", "", "127.0.0.1")))
	if _, err := s.CreateDatabaseServer(at("again", "", "localhost")); !errors.Is(err, ErrInvalid) {
		t.Errorf("airlockd's own machine by another name: %v", err)
	}

	// From one way to the other.
	d = must[DatabaseServer](t)(s.UpdateDatabaseServer("direct", func(d *DatabaseServer) error {
		d.Connection, d.TLS = "web-1", ""
		return nil
	}))
	if d.Direct() || d.Host != "db.example.com" {
		t.Errorf("behind a connection: %+v", d)
	}
	d = must[DatabaseServer](t)(s.UpdateDatabaseServer("direct", func(d *DatabaseServer) error {
		d.Connection, d.CA = "", testCA(t)
		return nil
	}))
	if !d.Direct() || d.CA == "" || d.TLS != TLSVerify {
		t.Errorf("direct again: %+v", d)
	}
}

func TestDatabaseNames(t *testing.T) {
	for _, s := range []string{"dev/shop", "dev/a/b", "dev/ü"} {
		if r, err := ParseDatabaseRef(s); err != nil || r.String() != s || r.Server != "dev" {
			t.Errorf("%q: %+v, %v", s, r, err)
		}
	}
	for _, s := range []string{"", "shop", "dev/", "/shop", "a b/shop"} {
		if _, err := ParseDatabaseRef(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", s, err)
		}
	}
	long := strings.Repeat("a", 64)
	for _, c := range []struct {
		engine, name string
		ok           bool
	}{
		{EnginePostgreSQL, "shop", true}, {EnginePostgreSQL, `we"ird/x`, true}, {EnginePostgreSQL, long[1:], true},
		// PostgreSQL would cut it to another's name.
		{EnginePostgreSQL, long, false}, {EngineMariaDB, long, true}, {EngineMariaDB, long + "a", false},
		{EnginePostgreSQL, "postgres", false}, {EnginePostgreSQL, "template1", false}, {EnginePostgreSQL, "mysql", true},
		{EngineMariaDB, "MySQL", false}, {EngineMariaDB, "sys", false}, {EngineMariaDB, "postgres", true},
		{EnginePostgreSQL, "", false}, {EnginePostgreSQL, "a\nb", false}, {EngineMariaDB, "shop ", false}, {EngineMariaDB, "a\xff", false},
	} {
		if err := CheckDatabaseName(c.engine, c.name); (err == nil) != c.ok {
			t.Errorf("%s %q: %v", c.engine, c.name, err)
		}
	}
}
