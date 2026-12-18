package store

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/vault"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func keyring(t *testing.T) *vault.Keyring {
	t.Helper()
	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func def(t *testing.T, name string) spec.Definition {
	t.Helper()
	var d spec.Definition
	raw := `{"name":"` + name + `","type":"shell","description":"d",
		"params":{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer","minimum":1,"maximum":9}}},
		"args":["{n}"]}`
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func TestFileMode(t *testing.T) {
	p := filepath.Join(t.TempDir(), "airlock.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
}

func TestScriptVersions(t *testing.T) {
	s := open(t)
	d := def(t, "disk_free")
	v1 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -h\n"), "first", SaveCreate))
	if v1.Version != 1 {
		t.Fatalf("v1 = %d", v1.Version)
	}
	if _, err := s.SaveScript(d, []byte("x"), "", SaveCreate); !errors.Is(err, ErrExists) {
		t.Fatalf("create twice: %v", err)
	}
	if _, err := s.SaveScript(def(t, "nope"), []byte("x"), "", SaveUpdate); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	// Same content: no new version.
	same := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -h\n"), "again", SaveAny))
	if same.Version != 1 {
		t.Fatalf("identical save made version %d", same.Version)
	}
	v2 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -hT\n"), "types", SaveUpdate))
	if v2.Version != 2 {
		t.Fatalf("v2 = %d", v2.Version)
	}
	if err := s.RollbackScript("disk_free", 1); err != nil {
		t.Fatal(err)
	}
	sc, cur, err := s.GetScript("disk_free")
	if err != nil {
		t.Fatal(err)
	}
	if sc.Current != 1 || sc.Latest != 2 || string(cur.Body) != "df -h\n" {
		t.Fatalf("after rollback: %+v %q", sc, cur.Body)
	}
	// A save after rollback gets a new number, never reusing one.
	v3 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df\n"), "", SaveUpdate))
	if v3.Version != 3 {
		t.Fatalf("v3 = %d", v3.Version)
	}
	hist := must[[]ScriptVersion](t)(s.ScriptHistory("disk_free"))
	if len(hist) != 3 || hist[0].Version != 1 || hist[2].Version != 3 {
		t.Fatalf("history %+v", hist)
	}
	if err := s.RollbackScript("disk_free", 9); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rollback to missing: %v", err)
	}
	all := must[map[string]ScriptVersion](t)(s.CurrentScripts())
	if all["disk_free"].Version != 3 {
		t.Fatalf("current scripts %+v", all)
	}
}

func TestScriptValidation(t *testing.T) {
	s := open(t)
	if _, err := s.SaveScript(def(t, "read_file"), []byte("x"), "", SaveCreate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("built-in name: %v", err)
	}
	if _, err := s.SaveScript(def(t, "list_targets"), []byte("x"), "", SaveCreate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("list_targets: %v", err)
	}
	if _, err := s.SaveScript(def(t, "ok_name"), nil, "", SaveCreate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty body: %v", err)
	}
	bad := def(t, "bad_args")
	bad.Args = []string{"{missing}"}
	if _, err := s.SaveScript(bad, []byte("x"), "", SaveCreate); !errors.Is(err, ErrInvalid) {
		t.Fatalf("undeclared placeholder: %v", err)
	}
}

// fixture creates a script, a group, a credential and a connection.
func fixture(t *testing.T, s *Store) *vault.Keyring {
	t.Helper()
	k := keyring(t)
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), "", SaveCreate))
	must[Group](t)(s.CreateGroup(Group{Name: "base", Scripts: []string{"uptime", "uptime"}, Builtins: []string{"read_file"}}))
	must[Credential](t)(s.PutCredential(Credential{Name: "web-key", Kind: CredentialSSHKey, PublicKey: "ssh-ed25519 AAAA"}, []byte("PRIVATE"), k, false))
	must[Connection](t)(s.CreateConnection(Connection{
		Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "web-key",
		Groups: []string{"base"}, Labels: map[string]string{"env": "prod"},
		Roots: map[string]string{"logs": "/var/log/app"},
	}))
	return k
}

func TestGroupsAndConnections(t *testing.T) {
	s := open(t)
	fixture(t, s)

	g := must[Group](t)(s.GetGroup("base"))
	if len(g.Scripts) != 1 {
		t.Fatalf("scripts not deduplicated: %v", g.Scripts)
	}
	if _, err := s.CreateGroup(Group{Name: "x", Scripts: []string{"ghost"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown script: %v", err)
	}
	if _, err := s.CreateGroup(Group{Name: "x", Builtins: []string{"rm_rf"}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown builtin: %v", err)
	}

	c := must[Connection](t)(s.GetConnection("web-1"))
	if c.Port != 22 || c.RunnerMode != RunnerKept {
		t.Fatalf("defaults not applied: %+v", c)
	}
	if _, err := s.CreateConnection(Connection{Name: "db", Host: "h", User: "u", Credential: "nope"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown credential: %v", err)
	}
	for name, bad := range map[string]Connection{
		"host":   {Name: "a", Host: "bad host", User: "u", Credential: "web-key"},
		"user":   {Name: "a", Host: "h", User: "-u", Credential: "web-key"},
		"mode":   {Name: "a", Host: "h", User: "u", Credential: "web-key", RunnerMode: "daemon"},
		"root":   {Name: "a", Host: "h", User: "u", Credential: "web-key", Roots: map[string]string{"r": "rel/path"}},
		"interp": {Name: "a", Host: "h", User: "u", Credential: "web-key", Interpreters: map[string]string{"python": "python3"}},
		"type":   {Name: "a", Host: "h", User: "u", Credential: "web-key", Interpreters: map[string]string{"cobol": "/bin/x"}},
		"port":   {Name: "a", Host: "h", User: "u", Credential: "web-key", TunnelPorts: []int{70000}},
		"name":   {Name: "A", Host: "h", User: "u", Credential: "web-key"},
	} {
		if _, err := s.CreateConnection(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want invalid, got %v", name, err)
		}
	}

	c = must[Connection](t)(s.UpdateConnection("web-1", func(c *Connection) error {
		c.RunnerMode = RunnerEphemeral
		c.TunnelPorts = []int{5432, 5432, 3306}
		return nil
	}))
	if c.RunnerMode != RunnerEphemeral || len(c.TunnelPorts) != 2 || c.TunnelPorts[0] != 3306 {
		t.Fatalf("update: %+v", c)
	}
	if _, err := s.UpdateConnection("web-1", func(c *Connection) error { c.Name = "web-2"; return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("rename: %v", err)
	}

	// Referential integrity.
	if err := s.DeleteScript("uptime"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete used script: %v", err)
	}
	if err := s.DeleteGroup("base"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete used group: %v", err)
	}
	if err := s.DeleteCredential("web-key"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete used credential: %v", err)
	}
	if err := s.DeleteConnection("web-1"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteGroup("base"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteScript("uptime"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ScriptHistory("uptime"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("versions left behind: %v", err)
	}
}

func TestCredentials(t *testing.T) {
	s := open(t)
	k := fixture(t, s)

	c := must[Credential](t)(s.GetCredential("web-key"))
	if c.Sealed != nil {
		t.Fatal("GetCredential exposed the sealed secret")
	}
	for _, c := range must[[]Credential](t)(s.ListCredentials()) {
		if c.Sealed != nil {
			t.Fatal("ListCredentials exposed the sealed secret")
		}
	}
	_, secret, err := s.CredentialSecret("web-key", k)
	if err != nil || string(secret) != "PRIVATE" {
		t.Fatalf("secret %q %v", secret, err)
	}
	if _, _, err := s.CredentialSecret("web-key", keyring(t)); err == nil {
		t.Fatal("other vault opened the secret")
	}
	if _, err := s.PutCredential(Credential{Name: "web-key", Kind: CredentialPassword, User: "u"}, []byte("pw"), k, false); !errors.Is(err, ErrExists) {
		t.Fatalf("replace without flag: %v", err)
	}
	if _, err := s.PutCredential(Credential{Name: "db", Kind: CredentialPassword}, []byte("pw"), k, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("password without user: %v", err)
	}
	var sealed *vault.Keyring
	if _, err := s.PutCredential(Credential{Name: "db", Kind: CredentialPassword, User: "u"}, []byte("pw"), sealed, false); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed vault: %v", err)
	}
}

func TestTokens(t *testing.T) {
	s := open(t)
	fixture(t, s)

	tok, secret, err := s.CreateToken(Token{Name: "acme", Kind: TokenAgent, Labels: map[string]string{"env": "prod"},
		Tools: []string{"uptime"}, CIDRs: []string{"10.0.0.7", "192.168.1.9/24"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) < 40 || secret[:4] != AgentPrefix {
		t.Fatalf("secret %q", secret)
	}
	if tok.CIDRs[0] != "10.0.0.7/32" || tok.CIDRs[1] != "192.168.1.0/24" {
		t.Fatalf("cidrs %v", tok.CIDRs)
	}
	got, err := s.LookupToken(secret)
	if err != nil || got.Name != "acme" {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	if _, err := s.LookupToken(secret + "x"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong secret: %v", err)
	}
	conn := must[Connection](t)(s.GetConnection("web-1"))
	if !got.AllowsConnection(&conn) || !got.AllowsTool("uptime") || got.AllowsTool("read_file") || !got.AllowsTool(ListTargetsTool) {
		t.Fatal("scope checks wrong")
	}
	if !got.AllowsAddr(netip.MustParseAddr("192.168.1.200")) || got.AllowsAddr(netip.MustParseAddr("10.0.0.8")) {
		t.Fatal("cidr checks wrong")
	}
	if !got.AllowsAddr(netip.MustParseAddr("::ffff:10.0.0.7")) {
		t.Fatal("mapped address not unmapped")
	}

	if _, _, err := s.CreateToken(Token{Name: "own", Kind: TokenOwner, AllTools: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("scoped owner token: %v", err)
	}
	if _, err := s.UpdateToken("acme", func(t *Token) error { t.Kind = TokenOwner; return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("kind change: %v", err)
	}

	// Expiry.
	_, esecret, err := s.CreateToken(Token{Name: "short", Kind: TokenAgent, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, err := s.LookupToken(esecret); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired token: %v", err)
	}

	if err := s.RevokeToken("acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LookupToken(secret); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoked token: %v", err)
	}
}

func TestBreakers(t *testing.T) {
	s := open(t)
	_, first, err := s.TripBreaker("web-1", "auth failed", time.Hour)
	if err != nil || !first {
		t.Fatalf("first trip: %v %v", first, err)
	}
	_, again, _ := s.TripBreaker("web-1", "auth failed", time.Hour)
	if again {
		t.Fatal("open breaker tripped twice")
	}
	if _, open, _ := s.OpenBreaker("web-1"); !open {
		t.Fatal("breaker not open")
	}
	s.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if _, open, _ := s.OpenBreaker("web-1"); open {
		t.Fatal("breaker did not expire")
	}
	if _, manual, _ := s.TripBreaker("web-1", "x", 0); !manual {
		t.Fatal("expired breaker not re-tripped")
	}
	s.now = func() time.Time { return time.Now().Add(100 * time.Hour) }
	if l, _ := s.ListBreakers(); len(l) != 1 {
		t.Fatal("manual breaker expired")
	}
	if err := s.ResetBreaker("web-1"); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.ListBreakers(); len(l) != 0 {
		t.Fatal("reset failed")
	}
}

func TestWatch(t *testing.T) {
	s := open(t)
	ch, cancel := s.Watch()
	defer cancel()
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), "", SaveCreate))
	must[ScriptVersion](t)(s.SaveScript(def(t, "other"), []byte("x"), "", SaveCreate))
	select {
	case <-ch:
	default:
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals did not coalesce")
	default:
	}
	// An identical save is not a change.
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), "", SaveAny))
	select {
	case <-ch:
		t.Fatal("no-op save signalled")
	default:
	}
}

func TestVaultHeader(t *testing.T) {
	s := open(t)
	if h, err := s.VaultHeader(); err != nil || h != nil {
		t.Fatalf("fresh store: %v %v", h, err)
	}
	secret := vault.ParseSecret([]byte(vault.GenerateKey()))
	h, k, err := vault.Init(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InitVault(h); err != nil {
		t.Fatal(err)
	}
	if err := s.InitVault(h); !errors.Is(err, ErrExists) {
		t.Fatalf("init twice: %v", err)
	}
	stored, err := s.VaultHeader()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := vault.Unlock(stored, secret)
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := k.Seal("a", []byte("b"))
	if pt, err := k2.Open("a", ct); err != nil || string(pt) != "b" {
		t.Fatal("stored header does not unlock the same key")
	}
}

func TestBatchImports(t *testing.T) {
	s := open(t)
	k := fixture(t, s)
	res, err := s.PutCredentials([]CredentialInput{
		{Credential: Credential{Name: "db", Kind: CredentialPassword, User: "app"}, Secret: []byte("pw")},
		{Credential: Credential{Name: "web-key", Kind: CredentialSSHKey, PublicKey: "ssh-ed25519 BBBB"}, Secret: []byte("NEW")},
	}, k, false)
	if !errors.Is(err, ErrExists) || res != nil {
		t.Fatalf("existing name without replace: %v", err)
	}
	if _, err := s.GetCredential("db"); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed batch was partly applied")
	}
	res, err = s.PutCredentials([]CredentialInput{
		{Credential: Credential{Name: "db", Kind: CredentialPassword, User: "app"}, Secret: []byte("pw")},
		{Credential: Credential{Name: "web-key", Kind: CredentialSSHKey, PublicKey: "ssh-ed25519 BBBB"}, Secret: []byte("NEW")},
	}, k, true)
	if err != nil || len(res) != 2 || res[1].Action != ActionReplaced {
		t.Fatalf("%+v %v", res, err)
	}
	exp, err := s.ExportCredentials(nil, k)
	if err != nil || len(exp) != 2 || string(exp[1].Secret) != "NEW" {
		t.Fatalf("export %+v %v", exp, err)
	}
	if one, err := s.ExportCredentials([]string{"db"}, k); err != nil || len(one) != 1 || one[0].Credential.Name != "db" {
		t.Fatalf("export one: %+v %v", one, err)
	}
	if _, err := s.ExportCredentials([]string{"ghost"}, k); !errors.Is(err, ErrNotFound) {
		t.Fatalf("export unknown: %v", err)
	}

	batch := []Connection{
		{Name: "a", Host: "a.example.com", User: "u", Credential: "db"},
		{Name: "b", Host: "b.example.com", User: "u", Credential: "nope"},
	}
	if _, err := s.ImportConnections(batch, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("bad item: %v", err)
	}
	if _, err := s.GetConnection("a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("failed connection batch was partly applied")
	}
	batch[1].Credential = "db"
	if res, err := s.ImportConnections(batch, false); err != nil || len(res) != 2 {
		t.Fatalf("%+v %v", res, err)
	}
}
