package store

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/builtin"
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
	v1 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -h\n"), ScriptEdit{Note: "first", Mode: SaveCreate}))
	if v1.Version != 1 {
		t.Fatalf("v1 = %d", v1.Version)
	}
	if _, err := s.SaveScript(d, []byte("x"), ScriptEdit{Mode: SaveCreate}); !errors.Is(err, ErrExists) {
		t.Fatalf("create twice: %v", err)
	}
	if _, err := s.SaveScript(def(t, "nope"), []byte("x"), ScriptEdit{Mode: SaveUpdate}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	// Same content: no new version.
	same := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -h\n"), ScriptEdit{Note: "again"}))
	if same.Version != 1 {
		t.Fatalf("identical save made version %d", same.Version)
	}
	v2 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df -hT\n"), ScriptEdit{Note: "types", Mode: SaveUpdate}))
	if v2.Version != 2 {
		t.Fatalf("v2 = %d", v2.Version)
	}
	// An edit begun at version 1 does not overwrite version 2 unseen.
	if _, err := s.SaveScript(d, []byte("df -i\n"), ScriptEdit{Mode: SaveUpdate, Base: 1}); !errors.Is(err, ErrStale) {
		t.Fatalf("stale edit: %v", err)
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
	v3 := must[ScriptVersion](t)(s.SaveScript(d, []byte("df\n"), ScriptEdit{Mode: SaveUpdate}))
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
	if _, err := s.SaveScript(def(t, "read_file"), []byte("x"), ScriptEdit{Mode: SaveCreate}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("built-in name: %v", err)
	}
	if _, err := s.SaveScript(def(t, "list_targets"), []byte("x"), ScriptEdit{Mode: SaveCreate}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("list_targets: %v", err)
	}
	if _, err := s.SaveScript(def(t, "ok_name"), nil, ScriptEdit{Mode: SaveCreate}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty body: %v", err)
	}
	bad := def(t, "bad_args")
	bad.Args = []string{"{missing}"}
	if _, err := s.SaveScript(bad, []byte("x"), ScriptEdit{Mode: SaveCreate}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("undeclared placeholder: %v", err)
	}
}

// fixture creates a script, a credential and a connection.
func fixture(t *testing.T, s *Store) *vault.Keyring {
	t.Helper()
	k := keyring(t)
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), ScriptEdit{Mode: SaveCreate}))
	must[Credential](t)(s.PutCredential(Credential{Name: "web-key", Kind: CredentialSSHKey, PublicKey: "ssh-ed25519 AAAA"}, []byte("PRIVATE"), k, false))
	must[Connection](t)(s.CreateConnection(Connection{
		Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "web-key",
		Tags:  []string{"prod"},
		Roots: map[string]string{"logs": "/var/log/app"},
	}))
	return k
}

func TestConnections(t *testing.T) {
	s := open(t)
	fixture(t, s)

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

	if c := must[Connection](t)(s.UpdateConnection("web-1", func(c *Connection) error {
		c.RunnerMode = RunnerNone
		return nil
	})); c.RunnerMode != RunnerNone {
		t.Fatalf("runner mode none: %+v", c)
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
	if err := s.DeleteCredential("web-key"); !errors.Is(err, ErrInUse) {
		t.Fatalf("delete used credential: %v", err)
	}
	if err := s.DeleteConnection("web-1"); err != nil {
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

	// What the store hands out carries no sealed secret, in any encoding.
	for _, v := range []any{must[Credential](t)(s.GetCredential("web-key")), must[[]Credential](t)(s.ListCredentials())} {
		if b, _ := json.Marshal(v); bytes.Contains(b, []byte("sealed")) {
			t.Fatalf("the sealed secret is exposed: %s", b)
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

	tok, secret, err := s.CreateToken(Token{Name: "acme", Kind: TokenAgent, Connections: Scope{Tags: []string{"prod"}},
		Tools: Scope{Names: []string{"uptime"}}, CIDRs: []string{"10.0.0.7", "192.168.1.9/24"}})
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
	if !got.AllowsConnection(&conn) || !got.AllowsTool("uptime", nil) || got.AllowsTool("read_file", nil) || !got.AllowsTool(builtin.ListTargets, nil) {
		t.Fatal("scope checks wrong")
	}
	if !got.AllowsAddr(netip.MustParseAddr("192.168.1.200")) || got.AllowsAddr(netip.MustParseAddr("10.0.0.8")) {
		t.Fatal("cidr checks wrong")
	}
	if !got.AllowsAddr(netip.MustParseAddr("::ffff:10.0.0.7")) {
		t.Fatal("mapped address not unmapped")
	}

	// Owner tokens cannot claim limits the API would not apply.
	for _, tok := range []Token{
		{Name: "own-cidr", Kind: TokenOwner, CIDRs: []string{"10.0.0.5/32"}},
		{Name: "cli-rate", Kind: TokenCLI, RatePerMinute: 10},
	} {
		if _, _, err := s.CreateToken(tok); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", tok.Name, err)
		}
	}
	if _, _, err := s.CreateToken(Token{Name: "own", Kind: TokenOwner, Tools: Scope{All: true}}); !errors.Is(err, ErrInvalid) {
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
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), ScriptEdit{Mode: SaveCreate}))
	must[ScriptVersion](t)(s.SaveScript(def(t, "other"), []byte("x"), ScriptEdit{Mode: SaveCreate}))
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
	must[ScriptVersion](t)(s.SaveScript(def(t, "uptime"), []byte("uptime"), ScriptEdit{}))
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

func TestCLITokens(t *testing.T) {
	s := open(t)
	base := time.Now().UTC()
	s.now = func() time.Time { return base }

	tok, secret, err := s.CreateToken(Token{Name: "cli-1", Kind: TokenCLI})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, CLIPrefix) || !tok.Expires.Equal(base.Add(CLISessionMax)) {
		t.Fatalf("secret %q expires %v", secret, tok.Expires)
	}
	if got, err := s.LookupToken(secret); err != nil || got.Kind != TokenCLI {
		t.Fatalf("lookup: %+v %v", got, err)
	}
	for _, bad := range []Token{
		{Name: "cli-2", Kind: TokenCLI, Expires: base.Add(CLISessionMax + time.Minute)},
		{Name: "cli-3", Kind: TokenCLI, Tools: Scope{All: true}},
	} {
		if _, _, err := s.CreateToken(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
	// A session cannot be stretched past its limit, or made endless.
	for _, exp := range []time.Time{{}, base.Add(48 * time.Hour)} {
		if _, err := s.UpdateToken("cli-1", func(t *Token) error { t.Expires = exp; return nil }); !errors.Is(err, ErrInvalid) {
			t.Errorf("update expiry to %v: %v", exp, err)
		}
	}

	// Expired CLI sessions are swept when the next one is made; expired
	// agent tokens stay listed.
	if _, _, err := s.CreateToken(Token{Name: "old-agent", Kind: TokenAgent, Expires: base.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return base.Add(CLISessionMax + time.Minute) }
	if _, err := s.LookupToken(secret); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired lookup: %v", err)
	}
	if _, _, err := s.CreateToken(Token{Name: "cli-4", Kind: TokenCLI}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetToken("cli-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired session kept: %v", err)
	}
	if _, err := s.GetToken("old-agent"); err != nil {
		t.Fatalf("expired agent token swept: %v", err)
	}
	if _, err := s.LookupToken(secret); !errors.Is(err, ErrNotFound) {
		t.Fatalf("swept secret: %v", err)
	}
}

func TestTokenTunnelPorts(t *testing.T) {
	s := open(t)
	tok, _, err := s.CreateToken(Token{Name: "db", Kind: TokenAgent, Connections: Scope{Names: []string{"web-1"}}, TunnelPorts: []int{5432, 80, 5432}})
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(tok.TunnelPorts) != "[80 5432]" {
		t.Fatalf("ports = %v, want sorted and unique", tok.TunnelPorts)
	}
	conn := &Connection{Name: "web-1", TunnelPorts: []int{5432}}
	if !tok.AllowsTunnel(conn, 5432) {
		t.Fatal("5432 refused")
	}
	if tok.AllowsTunnel(conn, 80) {
		t.Fatal("80 allowed though the connection does not list it")
	}
	if tok.AllowsTunnel(&Connection{Name: "web-2", TunnelPorts: []int{5432}}, 5432) {
		t.Fatal("connection outside the token's scope allowed")
	}
	owner := Token{Kind: TokenOwner}
	if owner.AllowsTunnel(conn, 5432) {
		t.Fatal("owner token allowed directly")
	}
	for _, bad := range []Token{
		{Name: "x", Kind: TokenAgent, TunnelPorts: []int{0}},
		{Name: "y", Kind: TokenAgent, TunnelPorts: []int{65536}},
		{Name: "z", Kind: TokenOwner, TunnelPorts: []int{5432}},
	} {
		if _, _, err := s.CreateToken(bad); err == nil {
			t.Fatalf("%s accepted", bad.Name)
		}
	}
}

func TestSSHKeys(t *testing.T) {
	s := open(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " me@laptop"
	k, err := s.AddSSHKey("laptop", line+"\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if k.Fingerprint != ssh.FingerprintSHA256(pk) || k.Comment != "me@laptop" || strings.Contains(k.PublicKey, "me@laptop") {
		t.Fatalf("key = %+v", k)
	}
	if _, err := s.AddSSHKey("laptop", line, ""); !errors.Is(err, ErrExists) {
		t.Fatalf("same name: %v", err)
	}
	if _, err := s.AddSSHKey("again", line, ""); !errors.Is(err, ErrExists) {
		t.Fatalf("same key under another name: %v", err)
	}
	got, err := s.FindSSHKey(pk)
	if err != nil || got.Name != "laptop" {
		t.Fatalf("find = %+v %v", got, err)
	}
	// A key can be bound to an agent token, and to nothing else.
	apub, _, _ := ed25519.GenerateKey(rand.Reader)
	apk, _ := ssh.NewPublicKey(apub)
	aline := string(ssh.MarshalAuthorizedKey(apk))
	if _, err := s.AddSSHKey("bot", aline, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing token: %v", err)
	}
	if _, _, err := s.CreateToken(Token{Name: "own", Kind: TokenOwner}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSSHKey("bot", aline, "own"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("owner token: %v", err)
	}
	if _, _, err := s.CreateToken(Token{Name: "agent", Kind: TokenAgent, Tools: Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	if k, err := s.AddSSHKey("bot", aline, "agent"); err != nil || k.Token != "agent" {
		t.Fatalf("bound key = %+v %v", k, err)
	}
	if err := s.RevokeToken("agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.FindSSHKey(apk); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a bound key outlived its token: %v", err)
	}
	if _, err := s.FindSSHKey(pk); err != nil {
		t.Fatalf("revoking a token removed the owner's key: %v", err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	opk, _ := ssh.NewPublicKey(other)
	if _, err := s.FindSSHKey(opk); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown key: %v", err)
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rpk, _ := ssh.NewPublicKey(&rsaKey.PublicKey)
	for _, bad := range []string{
		"not a key",
		`command="ls" ` + line,
		line + "\n" + line,
		string(ssh.MarshalAuthorizedKey(rpk)),
	} {
		if _, err := s.AddSSHKey("bad", bad, ""); !errors.Is(err, ErrInvalid) {
			t.Errorf("%.40q accepted: %v", bad, err)
		}
	}
	if keys, _ := s.ListSSHKeys(); len(keys) != 1 {
		t.Fatalf("keys = %+v", keys)
	}
	if err := s.DeleteSSHKey("laptop"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSSHKey("laptop"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

// The store alone sets a connection's secret names, creation time and
// detected architecture; what a caller puts in them is ignored.
func TestConnectionOwnedFields(t *testing.T) {
	s := open(t)
	fixture(t, s)
	created := must[Connection](t)(s.GetConnection("web-1")).Created
	if err := s.SetConnectionArch("web-1", "arm64"); err != nil {
		t.Fatal(err)
	}
	forged := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := s.UpdateConnection("web-1", func(c *Connection) error {
		*c = Connection{Name: "web-1", Host: c.Host, User: "deploy", Credential: "web-key", Arch: "riscv64",
			Created: forged, Secrets: map[string]time.Time{"FORGED": forged}}
		return nil
	})
	if err != nil || c.Arch != "arm64" || !c.Created.Equal(created) || len(c.Secrets) != 0 {
		t.Fatalf("a replaced connection kept the caller's fields: %+v %v", c, err)
	}
	c, err = s.UpdateConnection("web-1", func(c *Connection) error { c.Port = 2222; return nil })
	if err != nil || c.Arch != "" {
		t.Fatalf("the architecture outlived a change of port: %+v %v", c, err)
	}
	n, err := s.CreateConnection(Connection{Name: "web-2", Host: "h", User: "u", Credential: "web-key", Arch: "arm64",
		Created: forged, Secrets: map[string]time.Time{"FORGED": forged}})
	if err != nil || n.Arch != "" || n.Created.Equal(forged) || len(n.Secrets) != 0 {
		t.Fatalf("a new connection kept the caller's fields: %+v %v", n, err)
	}
}

func TestCurrentToken(t *testing.T) {
	s := open(t)
	now := time.Now().UTC()
	s.now = func() time.Time { return now }
	tok, _, err := s.CreateToken(Token{Name: "a", Kind: TokenAgent, Tools: Scope{All: true}, Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateToken("a", func(t *Token) error { t.Connections = Scope{All: true}; return nil }); err != nil {
		t.Fatal(err)
	}
	if cur, err := s.CurrentToken(tok); err != nil || !cur.Connections.All {
		t.Fatalf("an updated token is still the same token: %+v %v", cur, err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.CurrentToken(tok); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	now = now.Add(-2 * time.Hour)
	if err := s.RevokeToken("a"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(Token{Name: "a", Kind: TokenAgent, Tools: Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CurrentToken(tok); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a token made again under the same name passed as the old one: %v", err)
	}
	if b, _ := json.Marshal(must[Token](t)(s.GetToken("a"))); bytes.Contains(b, []byte("hash")) {
		t.Fatalf("the hash is exposed: %s", b)
	}
}

// Watchers hear about what decides who may do what, and nothing else.
func TestWatchScope(t *testing.T) {
	s := open(t)
	k := fixture(t, s)
	ch, cancel := s.Watch()
	defer cancel()
	signalled := func() bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}
	signalled()

	must[Credential](t)(s.PutCredential(Credential{Name: "other", Kind: CredentialPassword, User: "u"}, []byte("pw"), k, false))
	must[Connection](t)(s.SetConnectionSecret("web-1", "PGPASSWORD", []byte("x"), k))
	must[Settings](t)(s.SaveSettings(Settings{Theme: ThemeKanagawa}))
	must[Owner](t)(s.UpdateOwner(func(o *Owner) error { o.PasswordHash = "$argon2id$x"; return nil }))
	if signalled() {
		t.Fatal("a change outside what decides access signalled")
	}
	for name, change := range map[string]func() error{
		"connection": func() error {
			_, err := s.UpdateConnection("web-1", func(c *Connection) error { c.User = "root"; return nil })
			return err
		},
		"token": func() error {
			_, _, err := s.CreateToken(Token{Name: "a", Kind: TokenAgent, Tools: Scope{All: true}})
			return err
		},
		"switch": func() error {
			_, err := s.SetSwitches(func(sw *Switches) { sw.CLIApproval = false })
			return err
		},
	} {
		if err := change(); err != nil {
			t.Fatal(name, err)
		}
		if !signalled() {
			t.Fatalf("a %s change did not signal", name)
		}
	}
}

func TestDeleteDefaultCredential(t *testing.T) {
	s := open(t)
	k := fixture(t, s)
	must[Credential](t)(s.PutCredential(Credential{Name: "spare", Kind: CredentialPassword, User: "u"}, []byte("pw"), k, false))
	must[Settings](t)(s.SaveSettings(Settings{NewConnection: ConnectionDefaults{Credential: "spare"}}))
	if err := s.DeleteCredential("spare"); !errors.Is(err, ErrInUse) {
		t.Fatalf("deleting the default credential: %v", err)
	}
	must[Settings](t)(s.SaveSettings(Settings{}))
	if err := s.DeleteCredential("spare"); err != nil {
		t.Fatal(err)
	}
}
