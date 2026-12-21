package store

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestConnectionSecrets(t *testing.T) {
	s := open(t)
	k := fixture(t, s)
	const canary = "s3cret-canary-value"

	c := must[Connection](t)(s.SetConnectionSecret("web-1", "PGPASSWORD", []byte(canary), k))
	if _, ok := c.Secrets["PGPASSWORD"]; !ok {
		t.Fatalf("names %v", c.Secrets)
	}
	must[Connection](t)(s.SetConnectionSecret("web-1", "API_KEY", []byte("other"), k))
	got := must[map[string]string](t)(s.ConnectionSecrets("web-1", k))
	if got["PGPASSWORD"] != canary || got["API_KEY"] != "other" || len(got) != 2 {
		t.Fatalf("opened %v", got)
	}

	// Sealed: neither the connection record nor the database file holds it.
	if b, _ := os.ReadFile(s.db.Path()); bytes.Contains(b, []byte(canary)) {
		t.Fatal("the database file holds a secret in clear")
	}
	for _, c := range must[[]Connection](t)(s.ListConnections()) {
		if strings.Contains(c.Name+c.Description, canary) || c.Vars["PGPASSWORD"] != "" {
			t.Fatal("a secret leaked into the connection")
		}
	}
	if _, err := s.ConnectionSecrets("web-1", keyring(t)); err == nil {
		t.Fatal("another vault key opened a secret")
	}
	// A value sealed for one connection does not open as another's.
	_ = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bConnSecrets)
		return b.Put(secretKey("web-2", "PGPASSWORD"), b.Get(secretKey("web-1", "PGPASSWORD")))
	})
	if _, err := s.ConnectionSecrets("web-2", k); err == nil {
		t.Fatal("a value moved to another connection opened")
	}
	_ = s.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bConnSecrets).Delete(secretKey("web-2", "PGPASSWORD")) })

	// Replacing keeps one name and updates its time.
	before := c.Secrets["PGPASSWORD"]
	time.Sleep(time.Millisecond)
	c = must[Connection](t)(s.SetConnectionSecret("web-1", "PGPASSWORD", []byte("new"), k))
	if !c.Secrets["PGPASSWORD"].After(before) || len(c.Secrets) != 2 {
		t.Fatalf("replace: %v", c.Secrets)
	}

	// Updates and imports cannot add, drop or rename them.
	c = must[Connection](t)(s.UpdateConnection("web-1", func(c *Connection) error {
		c.Secrets = map[string]time.Time{"FORGED": time.Now()}
		return nil
	}))
	if _, ok := c.Secrets["FORGED"]; ok || len(c.Secrets) != 2 {
		t.Fatalf("update changed names: %v", c.Secrets)
	}
	in := c
	in.Secrets = nil
	in.Description = "replaced"
	must[[]ImportResult](t)(s.ImportConnections([]Connection{in}, true))
	if c := must[Connection](t)(s.GetConnection("web-1")); len(c.Secrets) != 2 {
		t.Fatalf("import replace dropped names: %v", c.Secrets)
	}
	fresh := Connection{Name: "web-3", Host: "h", User: "u", Credential: "web-key", Secrets: map[string]time.Time{"X": time.Now()}}
	if c := must[Connection](t)(s.CreateConnection(fresh)); c.Secrets != nil {
		t.Fatalf("create took names: %v", c.Secrets)
	}

	// Bad names and values.
	for name, v := range map[string]string{"1BAD": "v", "has-dash": "v", "OK_NAME": "", "NUL": "a\x00b", "BIG": strings.Repeat("x", MaxSecretSize+1)} {
		if _, err := s.SetConnectionSecret("web-1", name, []byte(v), k); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.SetConnectionSecret("nope", "X", []byte("v"), k); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown connection: %v", err)
	}

	// Remove one; then deleting the connection removes the rest.
	c = must[Connection](t)(s.DeleteConnectionSecret("web-1", "API_KEY"))
	if _, ok := c.Secrets["API_KEY"]; ok {
		t.Fatal("removed name kept")
	}
	if _, err := s.DeleteConnectionSecret("web-1", "API_KEY"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove twice: %v", err)
	}
	if err := s.DeleteConnection("web-1"); err != nil {
		t.Fatal(err)
	}
	must[Connection](t)(s.CreateConnection(Connection{Name: "web-1", Host: "h", User: "u", Credential: "web-key"}))
	if got, err := s.ConnectionSecrets("web-1", k); err != nil || got != nil {
		t.Fatalf("a new connection of the old name got its secrets: %v %v", got, err)
	}
}
