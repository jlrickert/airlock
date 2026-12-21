package owner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

type env struct {
	*Service
	ring   *audit.Ring
	secret string // the vault secret
	pub    ssh.PublicKey
}

var (
	viaAPI   = audit.Actor{Name: "laptop", Kind: access.KindOwner, Via: audit.ViaAPI, Addr: "192.0.2.7"}
	viaAdmin = audit.Actor{Name: audit.Owner, Kind: access.KindOwner, Via: audit.ViaAdmin}
)

// setup is a service on a new store with an open vault, host keys read
// from pub, and its records in a ring.
func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	secret := vault.GenerateKey()
	h, k, err := vault.Init(vault.ParseSecret([]byte(secret)))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitVault(h); err != nil {
		t.Fatal(err)
	}
	vs := &vault.State{}
	vs.Set(k)
	hk, _ := sshkey.Generate("")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	ring := audit.NewRing(100)
	s := &Service{
		Store: st, Vault: vs,
		FetchHostKey: func(_ context.Context, host string, _ int) (ssh.PublicKey, error) {
			if host == "down.example.com" {
				return nil, fmt.Errorf("%w: refused", transport.ErrUnreachable)
			}
			return pub, nil
		},
		Audit: audit.NewLog(ring.Handler(slog.NewJSONHandler(io.Discard, nil))),
	}
	if _, err := s.CreateCredential(viaAPI, wire.CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "pw"}); err != nil {
		t.Fatal(err)
	}
	return &env{Service: s, ring: ring, secret: secret, pub: pub}
}

// records returns the records of type typ.
func (e *env) records(typ string) []audit.Record {
	recs, _ := e.ring.Read(0, audit.Filter{Type: typ}, 100)
	return recs
}

func TestCode(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{badRequest("no"), wire.CodeBadRequest},
		{refuse(wire.CodeBusy, "full"), wire.CodeBusy},
		{fmt.Errorf("saving: %w", &spec.ProblemError{Problems: []string{"x"}}), wire.CodeInvalid},
		{fmt.Errorf("x: %w", store.ErrNotFound), wire.CodeNotFound},
		{fmt.Errorf("x: %w", store.ErrExists), wire.CodeConflict},
		{fmt.Errorf("x: %w", store.ErrStale), wire.CodeStale},
		{fmt.Errorf("x: %w", store.ErrInUse), wire.CodeInUse},
		{vault.ErrSealed, wire.CodeSealed},
		{fmt.Errorf("dial: %w", transport.ErrUnreachable), wire.CodeUnreachable},
		{fmt.Errorf("x: %w", transport.ErrHostKey), wire.CodeHostKey},
		{errors.New("disk on fire"), wire.CodeInternal},
	} {
		if got := Code(c.err); got != c.want {
			t.Errorf("Code(%v) = %q, want %q", c.err, got, c.want)
		}
	}
}

// A refused change is recorded too, as a refusal by whoever asked.
func TestRefusalsAreAudited(t *testing.T) {
	e := setup(t)
	_, _, err := e.CreateToken(viaAPI, store.Token{Name: "minted", Kind: store.TokenOwner})
	if Code(err) != wire.CodeBadRequest {
		t.Fatalf("owner token over the API: %v", err)
	}
	recs := e.records(TokenCreate)
	if len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
	r := recs[0]
	if r.OK() || r.Str(audit.KeyActor) != "laptop" || r.Str(audit.KeyVia) != audit.ViaAPI || r.Str(audit.KeySubject) != "minted" || r.Str("kind") != store.TokenOwner {
		t.Fatalf("record %v", r.Attrs)
	}
	if _, _, err := e.CreateOwnerToken(viaAdmin, "", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if recs := e.records(TokenCreate); len(recs) != 2 || !recs[1].OK() || recs[1].Str(audit.KeyVia) != audit.ViaAdmin {
		t.Fatalf("records %+v", recs)
	}
}

// An edit begun from an older version than the latest is refused, from
// any front-end, and nothing is recorded as saved.
func TestScriptStaleEdit(t *testing.T) {
	e := setup(t)
	var def spec.Definition
	if err := json.Unmarshal([]byte(`{"name": "uptime", "type": "shell", "description": "Load averages.",
		"params": {"type": "object", "additionalProperties": false, "properties": {}}}`), &def); err != nil {
		t.Fatal(err)
	}
	v1, err := e.SaveScript(viaAPI, def, []byte("uptime\n"), store.ScriptEdit{Mode: store.SaveCreate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.SaveScript(viaAPI, def, []byte("uptime -p\n"), store.ScriptEdit{Base: v1.Version}); err != nil {
		t.Fatal(err)
	}
	_, err = e.SaveScript(viaAPI, def, []byte("w\n"), store.ScriptEdit{Base: v1.Version})
	if Code(err) != wire.CodeStale {
		t.Fatalf("stale edit: %v", err)
	}
	if recs := e.records(ScriptSave); len(recs) != 2 {
		t.Fatalf("records %+v", recs)
	}
}

func TestImportConnections(t *testing.T) {
	e := setup(t)
	if _, err := e.Store.SaveSettings(store.Settings{NewConnection: store.ConnectionDefaults{RunnerMode: store.RunnerEphemeral}}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	item := func(name, fp string) wire.ConnectionFileItem {
		return wire.ConnectionFileItem{Connection: store.Connection{Name: name, Host: name + ".example.com", User: "deploy", Credential: "db"}, HostKeyFingerprint: fp}
	}
	fp := ssh.FingerprintSHA256(e.pub)
	for _, c := range []struct {
		items []wire.ConnectionFileItem
		code  string
	}{
		{nil, wire.CodeBadRequest},
		{[]wire.ConnectionFileItem{item("web-1", "")}, wire.CodeBadRequest},
		{[]wire.ConnectionFileItem{item("web-1", fp), item("web-2", "SHA256:wrong")}, wire.CodeInvalid},
		{[]wire.ConnectionFileItem{item("down", fp)}, wire.CodeUnreachable},
	} {
		if _, err := e.ImportConnections(ctx, viaAPI, c.items, false); Code(err) != c.code {
			t.Errorf("%d items: %v, want %s", len(c.items), err, c.code)
		}
	}
	if cs, _ := e.Store.ListConnections(); len(cs) != 0 {
		t.Fatalf("a refused import saved %+v", cs)
	}
	// The fingerprint may leave off its prefix.
	res, err := e.ImportConnections(ctx, viaAPI, []wire.ConnectionFileItem{item("web-1", fp[len("SHA256:"):]), item("web-2", fp)}, false)
	if err != nil || len(res) != 2 {
		t.Fatalf("import: %+v %v", res, err)
	}
	c, err := e.Store.GetConnection("web-1")
	if err != nil || c.User != "deploy" || c.Credential != "db" || c.Port != 22 || Fingerprint(c.HostKey) != fp {
		t.Fatalf("imported %+v %v", c, err)
	}
	// The owner's defaults fill what an item leaves out.
	if c.RunnerMode != store.RunnerEphemeral {
		t.Fatalf("defaults not applied: %+v", c)
	}
	// One record per connection, so each one's Activity tab shows it.
	recs := e.records(ConnectionImport)
	if len(recs) != 2 {
		t.Fatalf("records %+v", recs)
	}
	for i, name := range []string{"web-1", "web-2"} {
		if recs[i].Str(audit.KeyTarget) != name || !recs[i].OK() {
			t.Errorf("record %d: %+v", i, recs[i])
		}
	}
	if recs, _ := e.ring.Read(0, audit.Filter{Connection: "web-2"}, 10); len(recs) != 1 {
		t.Errorf("web-2's activity: %+v", recs)
	}
}

// Unblocking says whether there was a block; only a cleared one is
// recorded, under the connection.
func TestResetBreaker(t *testing.T) {
	e := setup(t)
	if _, err := e.ResetBreaker(viaAPI, "web-1"); Code(err) != wire.CodeNotFound {
		t.Fatalf("missing connection: %v", err)
	}
	if _, err := e.CreateConnection(viaAPI, store.Connection{Name: "web-1", Host: "web-1.example.com", User: "u", Credential: "db",
		HostKey: string(ssh.MarshalAuthorizedKey(e.pub))}); err != nil {
		t.Fatal(err)
	}
	if cleared, err := e.ResetBreaker(viaAPI, "web-1"); cleared || err != nil {
		t.Fatalf("not blocked: %v %v", cleared, err)
	}
	if _, _, err := e.Store.TripBreaker("web-1", "login rejected", time.Hour); err != nil {
		t.Fatal(err)
	}
	if cleared, err := e.ResetBreaker(viaAPI, "web-1"); !cleared || err != nil {
		t.Fatalf("blocked: %v %v", cleared, err)
	}
	recs, _ := e.ring.Read(0, audit.Filter{Connection: "web-1", Type: BreakerReset}, 10)
	if len(recs) != 1 {
		t.Fatalf("records %+v", recs)
	}
}

// Wrong vault secrets count against the caller's address and, over the
// API, their token.
func TestUnlockLimited(t *testing.T) {
	e := setup(t)
	e.Vault.Set(nil)
	ctx := context.Background()
	for range 5 {
		if err := e.Unlock(ctx, viaAPI, []byte("wrong")); Code(err) != wire.CodeUnauthorized {
			t.Fatalf("wrong secret: %v", err)
		}
	}
	// Another address with the same token is still refused.
	moved := viaAPI
	moved.Addr = "198.51.100.1"
	if err := e.Unlock(ctx, moved, []byte(e.secret)); Code(err) != wire.CodeRateLimited {
		t.Fatalf("after five wrong secrets: %v", err)
	}
	if recs := e.records(VaultUnlock); len(recs) != 6 || recs[0].OK() || recs[5].OK() {
		t.Fatalf("records %d", len(recs))
	}
}

// The admin socket, on the gateway's own machine, is not limited.
func TestUnlockAdmin(t *testing.T) {
	e := setup(t)
	e.Vault.Set(nil)
	ctx := context.Background()
	for range 6 {
		if err := e.Unlock(ctx, viaAdmin, []byte("wrong")); Code(err) != wire.CodeUnauthorized {
			t.Fatalf("admin: %v", err)
		}
	}
	if err := e.Unlock(ctx, viaAdmin, []byte(e.secret)); err != nil || e.Vault.Sealed() {
		t.Fatalf("admin unlock: %v", err)
	}
	recs := e.records(VaultUnlock)
	if len(recs) != 7 || recs[0].OK() || !recs[6].OK() {
		t.Fatalf("records %d", len(recs))
	}
}

// Setting the password from the admin socket turns TOTP off and ends
// every web session.
func TestSetPassword(t *testing.T) {
	e := setup(t)
	now := time.Now()
	if err := e.Store.PutWebSession(store.WebSession{ID: "s1", Created: now, LastSeen: now}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := e.SetPassword(viaAdmin, "short"); Code(err) != wire.CodeBadRequest {
		t.Fatalf("weak password: %v", err)
	}
	if err := e.SetPassword(viaAdmin, "correct horse battery staple"); err != nil {
		t.Fatal(err)
	}
	if ws, _ := e.Store.ListWebSessions(); len(ws) != 0 {
		t.Fatalf("sessions left: %+v", ws)
	}
	if recs := e.records(PasswordSet); len(recs) != 1 || recs[0].Str(audit.KeyVia) != audit.ViaAdmin {
		t.Fatalf("records %+v", recs)
	}
}
