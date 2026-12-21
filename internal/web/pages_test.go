package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/wire"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

// upload posts a multipart form, as a page with a file field sends it.
func (h *harness) upload(path string, fields map[string]string, field, content string) *httptest.ResponseRecorder {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if h.cookie != nil {
		_ = mw.WriteField("csrf", h.session().CSRF)
	}
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if field != "" {
		fw, err := mw.CreateFormFile(field, "upload.json")
		if err != nil {
			h.t.Fatal(err)
		}
		_, _ = fw.Write([]byte(content))
	}
	_ = mw.Close()
	return h.do(req{method: "POST", path: path, body: &buf, contentType: mw.FormDataContentType()})
}

// esc is text as html/template writes it.
func esc(s string) string { return strings.ReplaceAll(html.EscapeString(s), "+", "&#43;") }

// stale moves the clock past the re-authentication window.
func (h *harness) stale() { h.clock.add(ReauthWindow + time.Second) }

// refresh signs in again, which counts as a full sign-in.
func (h *harness) refresh() {
	h.t.Helper()
	if w := h.post("/reauth", url.Values{"password": {testPassword}, "next": {"/"}}); w.Code != http.StatusSeeOther {
		h.t.Fatalf("reauth: %d %s", w.Code, w.Body)
	}
}

func reauthRedirect(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/reauth?next=") {
		t.Fatalf("got %d to %q, want a redirect to /reauth; body:\n%s", w.Code, w.Header().Get("Location"), w.Body)
	}
}

// hostKeys stands in for reading servers' host keys.
type hostKeys struct {
	mu   sync.Mutex
	keys map[string]ssh.PublicKey
	err  error
}

func newHostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func (k *hostKeys) set(host string, pk ssh.PublicKey) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.keys[host] = pk
}

func (k *hostKeys) fetch(_ context.Context, host string, port int) (ssh.PublicKey, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.err != nil {
		return nil, k.err
	}
	pk, ok := k.keys[fmt.Sprintf("%s:%d", host, port)]
	if !ok {
		return nil, fmt.Errorf("dial %s: %w", host, transport.ErrUnreachable)
	}
	return pk, nil
}

// fakeTools records owner runs.
type fakeTools struct {
	mu     sync.Mutex
	calls  []toolCall
	isErr  bool
	result string
	st     *store.Store
	// outputs are kept outputs by ID: stdout, then stderr.
	outputs map[string][2]string
}

func (f *fakeTools) ToolsFor(tok store.Token) ([]store.ToolInfo, error) {
	return gateway.ToolsFor(f.st, tok)
}

type toolCall struct {
	Tool, Connection string
	Params           map[string]json.RawMessage
	DryRun           bool
}

// ReadOutput pages outputs[id] (stdout, stderr) as the gateway does.
func (f *fakeTools) ReadOutput(id, stream string, offset, length int) (json.RawMessage, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.outputs[id]
	if !ok {
		return nil, false
	}
	text := o[0]
	if stream == "stderr" {
		text = o[1]
	}
	p := map[string]any{"total_bytes": len(text), "offset": offset, "text": ""}
	if offset < len(text) {
		end := min(offset+length, len(text))
		p["text"] = text[offset:end]
		if end < len(text) {
			p["next_offset"] = end
		}
	}
	b, _ := json.Marshal(p)
	return b, true
}

func (f *fakeTools) RunAsOwner(_ context.Context, who audit.Actor, tool, connection string, params map[string]json.RawMessage, dryRun bool) (bool, json.RawMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, toolCall{tool, connection, params, dryRun})
	return f.isErr, json.RawMessage(f.result), nil
}

type remote struct {
	*harness
	keys  *hostKeys
	tr    *fake.Transport
	tools *fakeTools
	k     *vault.Keyring
}

// setupRemote is a harness with a fake transport, host keys, tool runner
// and an initialized vault holding the keyring k, and the
// script uptime.
func setupRemote(t *testing.T, unlocked bool) *remote {
	t.Helper()
	rm := &remote{keys: &hostKeys{keys: map[string]ssh.PublicKey{}}, tr: &fake.Transport{}, tools: &fakeTools{result: `{"ok":true}`}}
	rm.harness = setup(t, func(c *Config) {
		c.Owner.Transport, c.Owner.FetchHostKey, c.Tools = rm.tr, rm.keys.fetch, rm.tools
	})
	rm.tools.st = rm.st
	hdr, k, err := vault.Init(vault.ParseSecret([]byte(vaultKey)))
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.st.InitVault(hdr); err != nil {
		t.Fatal(err)
	}
	rm.k = k
	if unlocked {
		rm.srv.cfg.Owner.Vault.Set(k)
	}
	d, _, _ := spec.Starter("uptime", "shell")
	if _, err := rm.st.SaveScript(d, []byte("uptime\n"), store.ScriptEdit{}); err != nil {
		t.Fatal(err)
	}
	return rm
}

// vaultKey is a raw vault key: HKDF, so tests stay fast.
var vaultKey = vault.GenerateKey()

func (rm *remote) credential(name string) {
	rm.t.Helper()
	key, err := sshkey.Generate("test")
	if err != nil {
		rm.t.Fatal(err)
	}
	if _, err := rm.st.PutCredential(store.Credential{Name: name, Kind: store.CredentialSSHKey, PublicKey: key.Public, Fingerprint: key.Fingerprint},
		key.Private, rm.k, false); err != nil {
		rm.t.Fatal(err)
	}
}

func (rm *remote) connection(name string, pk ssh.PublicKey) store.Connection {
	rm.t.Helper()
	c, err := rm.st.CreateConnection(store.Connection{Name: name, Host: name + ".example.com", User: "deploy", Credential: "key",
		Roots: map[string]string{"logs": "/var/log"}, HostKey: string(ssh.MarshalAuthorizedKey(pk))})
	if err != nil {
		rm.t.Fatal(err)
	}
	return c
}

func TestVaultPage(t *testing.T) {
	rm := setupRemote(t, false)
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/"}), 200, `href="/vault">Unlock`)
	expect(t, rm.do(req{method: "GET", path: "/vault"}), 200, "sealed", `name="secret"`)
	expect(t, rm.post("/vault/unlock", url.Values{"secret": {"not the key"}}), 422, "does not open the vault")
	if _, err := rm.srv.cfg.Owner.Vault.Keyring(); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("unlocked by a wrong secret: %v", err)
	}
	seeOther(t, rm.post("/vault/unlock", url.Values{"secret": {vaultKey}}), "/vault?notice=vault-unlocked")
	if _, err := rm.srv.cfg.Owner.Vault.Keyring(); err != nil {
		t.Fatal(err)
	}
	expect(t, rm.do(req{method: "GET", path: "/vault?notice=vault-unlocked"}), 200, "Vault unlocked.", "unlocked")
	if !rm.audited("msg=vault_unlock", "ok=true") {
		t.Fatalf("audit lacks the unlock:\n%s", rm.audit)
	}

	// Wrong secrets are limited like passwords, apart from them.
	rm.srv.cfg.Owner.Vault.Set(nil)
	for range 5 {
		rm.post("/vault/unlock", url.Values{"secret": {"not the key"}})
	}
	expect(t, rm.post("/vault/unlock", url.Values{"secret": {vaultKey}}), http.StatusTooManyRequests, "Too many")
	if w := rm.do(req{method: "GET", path: "/"}); w.Code != 200 {
		t.Fatal("the vault limit signed the owner out")
	}
}

func TestConnectionPages(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	pk := newHostKey(t)
	fp := ssh.FingerprintSHA256(pk)
	rm.keys.set("web-1.example.com:22", pk)
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/connections"}), 200, "No connections yet")
	expect(t, rm.do(req{method: "GET", path: "/connections/new"}), 200, `value="key"`, "Read the host key", `id="mode-none"`)

	form := url.Values{"name": {"web-1"}, "description": {"first"}, "host": {"web-1.example.com"}, "port": {"22"},
		"user": {"deploy"}, "credential": {"key"}, "runner_mode": {"kept"},
		"tags": {"dev"}, "new_tags": {"ops"}, "roots": {"logs=/var/log"}, "tunnel_ports": {"8080, 5432"}}
	// Step one reads the key and asks.
	w := rm.post("/connections", form)
	expect(t, w, 200, esc(fp), "Pin the key and create", `name="host_key_for" value="web-1.example.com:22"`)
	if _, err := rm.st.GetConnection("web-1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("saved before the key was confirmed: %v", err)
	}
	// Step two pins it.
	form.Set("host_key", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))))
	form.Set("host_key_for", "web-1.example.com:22")
	seeOther(t, rm.post("/connections", form), "/connections/web-1?notice=connection-saved")
	c, err := rm.st.GetConnection("web-1")
	if err != nil || owner.Fingerprint(c.HostKey) != fp || fmt.Sprint(c.Tags) != "[dev ops]" || c.Roots["logs"] != "/var/log" || c.Description != "first" ||
		fmt.Sprint(c.TunnelPorts) != "[5432 8080]" {
		t.Fatalf("saved %+v %v", c, err)
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200, `value="5432 8080"`)
	expect(t, rm.post("/connections", form), http.StatusConflict, "already a connection named web-1")

	// A key read for another address is read again.
	other := newHostKey(t)
	rm.keys.set("web-2.example.com:2222", other)
	form.Set("name", "web-2")
	form.Set("host", "web-2.example.com")
	form.Set("port", "2222")
	expect(t, rm.post("/connections", form), 200, esc(ssh.FingerprintSHA256(other)), `value="web-2.example.com:2222"`)
	// A fingerprint given up front saves in one step, or nothing.
	form.Del("host_key")
	form.Set("expected", fp)
	expect(t, rm.post("/connections", form), 422, "not the "+esc(fp))
	form.Set("expected", strings.TrimPrefix(ssh.FingerprintSHA256(other), "SHA256:"))
	seeOther(t, rm.post("/connections", form), "/connections/web-2?notice=connection-saved")
	// The form keeps what was sent when it is refused.
	bad := url.Values{"name": {"web-3"}, "host": {"web-3.example.com"}, "user": {"deploy"}, "credential": {"key"},
		"roots": {"no equals sign"}, "description": {"kept <b>"}}
	expect(t, rm.post("/connections", bad), 422, "Roots, line 1", "kept &lt;b&gt;")
	expect(t, rm.post("/connections", url.Values{"name": {"web-3"}, "host": {"nowhere.example.com"}, "user": {"deploy"}}), http.StatusBadGateway, "Could not read the host key")

	// The page.
	expect(t, rm.do(req{method: "GET", path: "/connections"}), 200, "/connections/web-1", "deploy@web-2.example.com:2222", "ready")
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, esc(fp), `aria-current="page">Overview`,
		`href="/connections?tag=dev"`, `href="/connections/web-1/tools" id="tab-tools">Tools <span class="count">`)
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings?notice=connection-saved"}), 200, "Connection saved.",
		`aria-current="page">Settings`, `name="tags" value="ops" checked`)
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/tools"}), 200,
		`href="/run/uptime?connection=web-1"`, `href="/run/read_file?connection=web-1"`)
	// What the owner did to it here is on its Activity tab.
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/activity"}), 200, "Recent activity", `href="/audit?connection=web-1"`,
		"connection_create")

	// Update; a new host forgets the architecture.
	if err := rm.st.SetConnectionArch("web-1", "x86_64"); err != nil {
		t.Fatal(err)
	}
	upd := url.Values{"description": {"edited"}, "host": {"web-1b.example.com"}, "port": {"22"}, "user": {"deploy"},
		"credential": {"key"}, "runner_mode": {"none"}, "roots": {"logs=/var/log"}}
	seeOther(t, rm.post("/connections/web-1", upd), "/connections/web-1/settings?notice=connection-saved")
	c, _ = rm.st.GetConnection("web-1")
	if c.Description != "edited" || c.Host != "web-1b.example.com" || c.RunnerMode != store.RunnerNone || c.Arch != "" ||
		owner.Fingerprint(c.HostKey) != fp || len(c.Tags) != 0 {
		t.Fatalf("updated %+v", c)
	}
	page := rm.do(req{method: "GET", path: "/connections/web-1/tools"})
	expect(t, page, 200, "Built-ins are not offered")
	if strings.Contains(page.Body.String(), "/run/read_file") {
		t.Fatal("a runner-less connection offers a built-in")
	}
	upd.Set("runner_mode", "sometimes")
	expect(t, rm.post("/connections/web-1", upd), 422, "runner_mode must be kept, ephemeral or none")
	upd.Set("runner_mode", "kept")
	upd.Set("credential", "missing")
	expect(t, rm.post("/connections/web-1", upd), 422, "missing")
	expect(t, rm.post("/connections/nope", upd), 404)
	upd.Set("credential", "key")

	// Shells: turning them on needs a fresh sign-in; turning them off does not.
	upd.Set("allow_shell", "1")
	seeOther(t, rm.post("/connections/web-1", upd), "/connections/web-1/settings?notice=connection-saved")
	if c, _ := rm.st.GetConnection("web-1"); !c.AllowShell {
		t.Fatal("allow_shell not saved")
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200, `name="allow_shell" value="1" aria-describedby="f-allow_shell-hint" checked`)
	upd.Del("allow_shell")
	rm.stale()
	seeOther(t, rm.post("/connections/web-1", upd), "/connections/web-1/settings?notice=connection-saved")
	if c, _ := rm.st.GetConnection("web-1"); c.AllowShell {
		t.Fatal("allow_shell not turned off")
	}
	upd.Set("allow_shell", "1")
	reauthRedirect(t, rm.post("/connections/web-1", upd))
	if c, _ := rm.st.GetConnection("web-1"); c.AllowShell {
		t.Fatal("a stale session turned shells on")
	}
	upd.Del("allow_shell")
	rm.login(testPassword)

	// Test, with and without success.
	rm.tr.TestFunc = func(_ context.Context, c store.Connection) (wire.TestReport, error) {
		return wire.TestReport{Connection: c.Name, Arch: "aarch64", RunnerMode: "kept", RunnerStatus: wire.RunnerInstalled,
			Probe:      &protocol.Probe{Interpreters: []protocol.InterpreterStatus{{Path: "/bin/sh", OK: true}, {Path: "/usr/bin/python3", Reason: "missing"}}},
			DurationMS: 42}, nil
	}
	expect(t, rm.post("/connections/web-1/test", nil), 200, "passed", "aarch64", "installed (kept)", "/usr/bin/python3", "missing", "42 ms")
	rm.tr.TestFunc = func(context.Context, store.Connection) (wire.TestReport, error) {
		return wire.TestReport{}, fmt.Errorf("dial tcp: no route to host: %w", transport.ErrUnreachable)
	}
	expect(t, rm.post("/connections/web-1/test", nil), 200, "failed", "no route to host: server unreachable")
	rm.tr.TestFunc = func(context.Context, store.Connection) (wire.TestReport, error) {
		return wire.TestReport{}, errors.New("a secret detail")
	}
	w = rm.post("/connections/web-1/test", nil)
	expect(t, w, 200, "The test failed. The gateway&#39;s log has the details.")
	if strings.Contains(w.Body.String(), "secret detail") {
		t.Fatal("an unclassified error reached the page")
	}

	// Uninstall.
	seeOther(t, rm.post("/connections/web-1/uninstall", nil), "/connections/web-1/settings?notice=runner-removed")
	rm.tr.UninstallFunc = func(context.Context, store.Connection) error { return fmt.Errorf("x: %w", transport.ErrAuth) }
	expect(t, rm.post("/connections/web-1/uninstall", nil), 200, "X: authentication failed.")

	// Blocked, then unblocked.
	if _, _, err := rm.st.TripBreaker("web-1", "the server refused the credential", 0); err != nil {
		t.Fatal(err)
	}
	expect(t, rm.do(req{method: "GET", path: "/connections"}), 200, "blocked")
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, "the server refused the credential", "Unblock")
	seeOther(t, rm.post("/connections/web-1/unblock", nil), "/connections/web-1?notice=connection-unblocked")
	if _, open, _ := rm.st.OpenBreaker("web-1"); open {
		t.Fatal("still blocked")
	}

	// Re-key needs a fresh sign-in, then a confirmation.
	newer := newHostKey(t)
	rm.keys.set("web-1b.example.com:22", newer)
	rm.stale()
	// So does creating one: a stale session could otherwise pin a key it
	// chose and point a credential at its own host.
	reauthRedirect(t, rm.post("/connections", url.Values{"name": {"evil"}, "host": {"evil.example.com"}, "user": {"deploy"}, "credential": {"key"},
		"host_key": {string(ssh.MarshalAuthorizedKey(newer))}, "host_key_for": {"evil.example.com:22"}}))
	if _, err := rm.st.GetConnection("evil"); err == nil {
		t.Fatal("a stale session created a connection")
	}
	reauthRedirect(t, rm.post("/connections/web-1/rekey", nil))
	reauthRedirect(t, rm.post("/connections/web-1/rekey/confirm", url.Values{"host_key": {string(ssh.MarshalAuthorizedKey(newer))}}))
	rm.refresh()
	expect(t, rm.post("/connections/web-1/rekey", nil), 200, "The server presents <code>"+esc(ssh.FingerprintSHA256(newer)))
	if c, _ := rm.st.GetConnection("web-1"); owner.Fingerprint(c.HostKey) != fp {
		t.Fatal("pinned before confirming")
	}
	expect(t, rm.post("/connections/web-1/rekey/confirm", url.Values{"host_key": {"not a key"}}), 422, "not a host key")
	seeOther(t, rm.post("/connections/web-1/rekey/confirm", url.Values{"host_key": {string(ssh.MarshalAuthorizedKey(newer))}}),
		"/connections/web-1?notice=host-key-pinned")
	if c, _ := rm.st.GetConnection("web-1"); owner.Fingerprint(c.HostKey) != ssh.FingerprintSHA256(newer) {
		t.Fatal("not pinned")
	}

	// Delete.
	seeOther(t, rm.post("/connections/web-2/delete", nil), "/connections?notice=connection-deleted")
	if _, err := rm.st.GetConnection("web-2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("not deleted")
	}
	expect(t, rm.post("/connections/web-2/delete", nil), 404)

	// Changes need the CSRF token.
	expect(t, rm.do(req{method: "POST", path: "/connections/web-1/delete", form: url.Values{}}), http.StatusForbidden)
}

func TestConnectionImport(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	pk := newHostKey(t)
	rm.keys.set("db-1.example.com:22", pk)
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/connections/import"}), 200, `enctype="multipart/form-data"`)

	item := func(fp string) string {
		return fmt.Sprintf(`[{"name":"db-1","host":"db-1.example.com","user":"deploy","credential":"key","tags":["base"],"host_key_fingerprint":%q}]`, fp)
	}
	expect(t, rm.upload("/connections/import", nil, "file", item("SHA256:wrong")), 422, "Connection db-1: the server presents host key", "not SHA256:wrong; nothing was imported")
	expect(t, rm.upload("/connections/import", nil, "file", `[{"name":"db-1","host":"db-1.example.com","user":"deploy","credential":"key"}]`), 422, "give host_key, or host_key_fingerprint")
	expect(t, rm.upload("/connections/import", nil, "file", `{"name":"x"}`), 422, "not a JSON list")
	expect(t, rm.upload("/connections/import", nil, "file", `[]`), 422, "lists no connections")
	expect(t, rm.upload("/connections/import", nil, "file", item(ssh.FingerprintSHA256(pk))), 200, "Imported", "/connections/db-1")
	c, err := rm.st.GetConnection("db-1")
	if err != nil || owner.Fingerprint(c.HostKey) != ssh.FingerprintSHA256(pk) {
		t.Fatalf("imported %+v %v", c, err)
	}
	// Pasted text works too; an existing name needs Replace.
	pasted := strings.Replace(item(ssh.FingerprintSHA256(pk)), `"user":"deploy"`, `"user":"admin"`, 1)
	expect(t, rm.upload("/connections/import", map[string]string{"json": pasted}, "", ""), http.StatusConflict, "Tick Replace")
	expect(t, rm.upload("/connections/import", map[string]string{"json": pasted, "replace": "1"}, "", ""), 200, "Imported")
	if c, _ := rm.st.GetConnection("db-1"); c.User != "admin" {
		t.Fatalf("not replaced: %+v", c)
	}
	// Importing can pin keys, so it needs a fresh sign-in.
	rm.stale()
	reauthRedirect(t, rm.upload("/connections/import", nil, "file", item(ssh.FingerprintSHA256(pk))))
}

func TestCredentialPages(t *testing.T) {
	rm := setupRemote(t, false)
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/credentials"}), 200, "No credentials yet")
	expect(t, rm.do(req{method: "GET", path: "/credentials/new"}), 200, `id="how-generate"`, `name="key_file"`)

	// The vault must be unlocked to add one.
	expect(t, rm.upload("/credentials", map[string]string{"name": "gen", "how": "generate"}, "", ""), http.StatusServiceUnavailable, "sealed")
	rm.srv.cfg.Owner.Vault.Set(rm.k)

	seeOther(t, rm.upload("/credentials", map[string]string{"name": "gen", "how": "generate"}, "", ""), "/credentials/gen?notice=credential-saved")
	gen, err := rm.st.GetCredential("gen")
	if err != nil || !strings.HasPrefix(gen.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("generated %+v %v", gen, err)
	}
	expect(t, rm.do(req{method: "GET", path: "/credentials/gen?notice=credential-saved"}), 200, "Credential saved.", esc(gen.PublicKey), esc(gen.Fingerprint))
	expect(t, rm.upload("/credentials", map[string]string{"name": "gen", "how": "generate"}, "", ""), http.StatusConflict, "Tick Replace")
	seeOther(t, rm.upload("/credentials", map[string]string{"name": "gen", "how": "generate", "replace": "1"}, "", ""), "/credentials/gen?notice=credential-saved")
	if again, _ := rm.st.GetCredential("gen"); again.Fingerprint == gen.Fingerprint {
		t.Fatal("replace kept the old key")
	}

	// A certificate authority: its page shows both ways a server can trust it.
	expect(t, rm.do(req{method: "GET", path: "/credentials/new"}), 200, `id="how-ca"`, `name="cert_ttl"`)
	expect(t, rm.upload("/credentials", map[string]string{"name": "ca", "how": "ca", "cert_ttl": "2s"}, "", ""), 422, "between 1m0s and 24h0m0s")
	expect(t, rm.upload("/credentials", map[string]string{"name": "ca", "how": "ca", "source_addresses": "nowhere"}, "", ""), 422, "not an address or CIDR")
	seeOther(t, rm.upload("/credentials", map[string]string{"name": "ca", "how": "ca", "cert_ttl": "10m", "source_addresses": "203.0.113.7\n10.1.0.0/16"}, "", ""),
		"/credentials/ca?notice=credential-saved")
	ca, err := rm.st.GetCredential("ca")
	if err != nil || ca.Kind != store.CredentialSSHCA || ca.TTL() != 10*time.Minute || len(ca.SourceAddresses) != 2 {
		t.Fatalf("authority %+v %v", ca, err)
	}
	caPage := rm.do(req{method: "GET", path: "/credentials/ca"})
	expect(t, caPage, 200, "Certificate authority", "<dd>10m</dd>", "<code>203.0.113.7/32</code>", "TrustedUserCAKeys /etc/ssh/airlock_ca.pub",
		"cert-authority "+esc(ca.PublicKey)+" airlock-ca:ca", "airlock never touches")
	checkNoInline(t, "certificate authority", caPage.Body.String())
	expect(t, rm.do(req{method: "GET", path: "/credentials"}), 200, "certificate authority")
	seeOther(t, rm.post("/credentials/ca/delete", nil), "/credentials?notice=credential-deleted")

	// A key of one's own, uploaded or pasted, with its passphrase.
	key, err := sshkey.Generate("mine")
	if err != nil {
		t.Fatal(err)
	}
	seeOther(t, rm.upload("/credentials", map[string]string{"name": "mine", "how": "key"}, "key_file", string(key.Private)), "/credentials/mine?notice=credential-saved")
	if c, _ := rm.st.GetCredential("mine"); c.Fingerprint != key.Fingerprint {
		t.Fatalf("uploaded key %+v", c)
	}
	_, secret, err := rm.st.CredentialSecret("mine", rm.k)
	if err != nil {
		t.Fatal(err)
	}
	if back, err := sshkey.Parse(secret, nil); err != nil || back.Fingerprint != key.Fingerprint {
		t.Fatalf("stored secret %v", err)
	}
	expect(t, rm.upload("/credentials", map[string]string{"name": "pasted", "how": "key", "private_key": "not a key"}, "", ""), 422)
	expect(t, rm.upload("/credentials", map[string]string{"name": "pasted", "how": "key"}, "", ""), 422, "Paste the private key")

	// A password.
	expect(t, rm.upload("/credentials", map[string]string{"name": "pw", "how": "password", "password": "hunter22"}, "", ""), 422, "password needs a user")
	seeOther(t, rm.upload("/credentials", map[string]string{"name": "pw", "how": "password", "user": "pwuser", "password": "hunter22"}, "", ""), "/credentials/pw?notice=credential-saved")
	expect(t, rm.do(req{method: "GET", path: "/credentials"}), 200, "/credentials/pw", "pwuser", esc(key.Fingerprint))
	expect(t, rm.upload("/credentials", map[string]string{"name": "Bad", "how": "generate"}, "", ""), 422, "lowercase letters")
	expect(t, rm.upload("/credentials", map[string]string{"name": "x", "how": "magic"}, "", ""), 422, "Choose how")

	// In use, it stays.
	pk := newHostKey(t)
	if _, err := rm.st.CreateConnection(store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "pw", HostKey: string(ssh.MarshalAuthorizedKey(pk))}); err != nil {
		t.Fatal(err)
	}
	seeOther(t, rm.post("/credentials/pw/delete", nil), "/credentials/pw?refused=in-use")
	expect(t, rm.do(req{method: "GET", path: "/credentials/pw?refused=in-use"}), 200, "Connections still use it", "/connections/web-1")
	seeOther(t, rm.post("/credentials/gen/delete", nil), "/credentials?notice=credential-deleted")
	expect(t, rm.post("/credentials/gen/delete", nil), 404)

	// Export, then import the bundle back.
	expect(t, rm.post("/credentials/export", url.Values{"passphrase": {"long enough pass"}, "confirm": {"different"}}), 422, "passphrases differ", "export-title")
	expect(t, rm.post("/credentials/export", url.Values{"passphrase": {"short"}, "confirm": {"short"}}), 422, "at least 12")
	w := rm.post("/credentials/export", url.Values{"passphrase": {"long enough pass"}, "confirm": {"long enough pass"}, "name": {"mine"}})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Disposition"), "attachment") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("export: %d %v", w.Code, w.Header())
	}
	bundleText := w.Body.String()
	if strings.Contains(bundleText, "PRIVATE KEY") {
		t.Fatal("the bundle is not encrypted")
	}
	expect(t, rm.do(req{method: "GET", path: "/credentials/import"}), 200, `name="passphrase"`)
	expect(t, rm.upload("/credentials/import", map[string]string{"passphrase": "wrong passphrase"}, "file", bundleText), 422)
	expect(t, rm.upload("/credentials/import", map[string]string{"passphrase": "long enough pass"}, "file", bundleText), http.StatusConflict, "Tick Replace")
	expect(t, rm.upload("/credentials/import", map[string]string{"passphrase": "long enough pass", "replace": "1"}, "file", bundleText), 200, "Imported", "/credentials/mine")
	// A plain list too.
	plain := `[{"name":"db","kind":"password","user":"app","password":"s3cret"}]`
	expect(t, rm.upload("/credentials/import", map[string]string{"json": plain}, "", ""), 200, "/credentials/db")
	if c, err := rm.st.GetCredential("db"); err != nil || c.User != "app" {
		t.Fatalf("plain import %+v %v", c, err)
	}
	expect(t, rm.upload("/credentials/import", nil, "", ""), 422, "Choose a file")

	// Each change needs a fresh sign-in.
	rm.stale()
	reauthRedirect(t, rm.upload("/credentials", map[string]string{"name": "late", "how": "generate"}, "", ""))
	reauthRedirect(t, rm.upload("/credentials/import", map[string]string{"json": plain}, "", ""))
	reauthRedirect(t, rm.post("/credentials/export", url.Values{"passphrase": {"long enough pass"}, "confirm": {"long enough pass"}}))
	reauthRedirect(t, rm.post("/credentials/mine/delete", nil))
	if _, err := rm.st.GetCredential("late"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a stale session added a credential")
	}
}

func TestTokenPages(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/tokens"}), 200, "No tokens yet")
	expect(t, rm.do(req{method: "GET", path: "/tokens/new"}), 200, `name="conn:web-1"`, `name="tool:uptime"`, `name="tool:read_file"`, `value="30d" selected`)

	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "expires": {"30d"}}), 422, "Choose the connections", "Choose the tools")
	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "tool:uptime": {"allow"}, "expires": {"forever"}}), 422, "Choose when")
	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "tool:uptime": {"allow"}, "expires": {"30d"}, "cidrs": {"not-an-ip"}}), 422, "cidr")
	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "tool:uptime": {"allow"}, "expires": {"30d"}, "tunnel_ports": {"99999"}}), 422, "tunnel port")
	w := rm.post("/tokens", url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "conn-tag:dev": {"allow"}, "tool:uptime": {"allow"}, "tool:read_file": {"allow"},
		"expires": {"30d"}, "cidrs": {"10.0.0.5\n10.1.0.0/16"}, "rate": {"30"}, "tunnel_ports": {"5432 80"}})
	expect(t, w, http.StatusCreated, "Copy it now", store.AgentPrefix)
	body := w.Body.String()
	i := strings.Index(body, `<p class="secret">`)
	secret := body[i+len(`<p class="secret">`):]
	secret = secret[:strings.Index(secret, "<")]
	tok, err := rm.st.LookupToken(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.Expires.Equal(rm.clock.now().Add(30*24*time.Hour)) || tok.RatePerMinute != 30 || len(tok.CIDRs) != 2 || fmt.Sprint(tok.Connections.Tags) != "[dev]" || len(tok.Tools.Names) != 2 ||
		fmt.Sprint(tok.TunnelPorts) != "[80 5432]" {
		t.Fatalf("token %+v", tok)
	}
	expect(t, rm.post("/tokens", url.Values{"name": {"agent"}, "conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"never"}}), http.StatusConflict, "already a token")
	page := rm.do(req{method: "GET", path: "/tokens"})
	expect(t, page, 200, "/tokens/agent", tok.Hint)
	if strings.Contains(page.Body.String(), secret) {
		t.Fatal("the list shows the secret")
	}

	// The created page hands over the command to save the token where the
	// agent runs, with a placeholder until public_url is set.
	if !strings.Contains(body, "airlock token save agent --server https://GATEWAY --token-stdin") || !strings.Contains(body, "api.public_url") {
		t.Fatalf("created page:\n%s", body)
	}
	// Last use: none since the start, then the time, address and way in.
	expect(t, page, 200, "Last used", "not since airlockd started")
	rm.st.NoteTokenUse("agent", "10.0.0.5", "mcp")
	expect(t, rm.do(req{method: "GET", path: "/tokens"}), 200, "from <code>10.0.0.5</code> (mcp)")
	one := rm.do(req{method: "GET", path: "/tokens/agent"})
	expect(t, one, 200, "from <code>10.0.0.5</code> (mcp)", "airlock token save agent --server https://GATEWAY")
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/activity"}), 200, `href="/audit?actor=agent"`)
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/settings"}), 200, "airlock tunnel open --token-name")
	rm.srv.cfg.PublicURL = "https://airlock.example.com:8443"
	one = rm.do(req{method: "GET", path: "/tokens/agent"})
	expect(t, one, 200, "airlock token save agent --server https://airlock.example.com:8443 --token-stdin")
	if strings.Contains(one.Body.String(), "GATEWAY") {
		t.Fatal("placeholder shown with public_url set")
	}
	rm.srv.cfg.PublicURL = ""

	// The audit page filters by who did it.
	alog := audit.NewLog(rm.ring.Handler(slog.NewTextHandler(io.Discard, nil)))
	alog.Record(audit.Event{Type: audit.ToolCall, Actor: audit.Actor{Name: "agent"}, Tool: "uptime", Target: "web-1"})
	alog.Record(audit.Event{Type: audit.ToolCall, Actor: audit.Actor{Name: "other"}, Tool: "read_file", Target: "web-1"})
	filtered := rm.do(req{method: "GET", path: "/audit?actor=agent"})
	expect(t, filtered, 200, "uptime", `value="agent"`, "actor=agent")
	if strings.Contains(filtered.Body.String(), "read_file") {
		t.Fatal("the token filter let another token's record through")
	}
	expect(t, filtered, 200, `href="/audit">who: agent <span`, `href="/audit">Clear all</a>`, `<a href="/connections/web-1"><code>web-1</code></a>`)
	// A token's activity tab shows its records, each with its connection.
	act := rm.do(req{method: "GET", path: "/tokens/agent/activity"})
	expect(t, act, 200, "uptime", `<a href="/connections/web-1"><code>web-1</code></a>`, `href="/audit?actor=agent"`)
	if strings.Contains(act.Body.String(), "read_file") || strings.Contains(act.Body.String(), `data-label="Who"`) {
		t.Fatal("a token's activity shows another token's record, or the token column")
	}

	// Update keeps the expiry unless asked, and the secret always.
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/settings"}), 200, `value="keep" selected`, "10.0.0.5/32", `value="30"`, `value="80 5432"`)
	seeOther(t, rm.post("/tokens/agent", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "tool:uptime": {"allow"}, "expires": {"keep"}}), "/tokens/agent/settings?notice=token-saved")
	upd, _ := rm.st.GetToken("agent")
	if !upd.Tools.All || len(upd.Tools.Names) != 0 || !upd.Expires.Equal(tok.Expires) || upd.Generation() != tok.Generation() || len(upd.CIDRs) != 0 || upd.RatePerMinute != 0 ||
		len(upd.TunnelPorts) != 0 {
		t.Fatalf("updated %+v", upd)
	}
	seeOther(t, rm.post("/tokens/agent", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"never"}}), "/tokens/agent/settings?notice=token-saved")
	if upd, _ := rm.st.GetToken("agent"); !upd.Expires.IsZero() || upd.Shell {
		t.Fatal("never kept an expiry")
	}
	seeOther(t, rm.post("/tokens/agent", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"keep"}, "shell": {"1"}}), "/tokens/agent/settings?notice=token-saved")
	if upd, _ := rm.st.GetToken("agent"); !upd.Shell {
		t.Fatal("shell not saved")
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/settings"}), 200, `name="shell" value="1" aria-describedby="f-shell-hint" checked`)
	// A name the token keeps that no longer exists stays ticked.
	if _, err := rm.st.UpdateToken("agent", func(t *store.Token) error {
		t.Tools.All, t.Tools.Names = false, []string{"gone_tool"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/agent/settings"}), 200, `name="tool:gone_tool" value="allow" checked`, "(no such tool)")

	// Owner tokens have no scope to edit.
	if _, _, err := rm.st.CreateToken(store.Token{Name: "boot", Kind: store.TokenOwner}); err != nil {
		t.Fatal(err)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/boot"}), 200, "An owner token reaches the whole API")
	expect(t, rm.post("/tokens/boot", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"keep"}}), 422, "no scope to change")

	// Creating and updating need a fresh sign-in; revoking does not.
	rm.stale()
	reauthRedirect(t, rm.post("/tokens", url.Values{"name": {"late"}, "conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"never"}}))
	reauthRedirect(t, rm.post("/tokens/agent", url.Values{"conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"keep"}}))
	seeOther(t, rm.post("/tokens/agent/revoke", nil), "/tokens?notice=token-revoked")
	if _, err := rm.st.LookupToken(secret); err == nil {
		t.Fatal("revoked token still works")
	}
	expect(t, rm.post("/tokens/agent/revoke", nil), 404)
}

func TestRunPage(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	var def spec.Definition
	if err := json.Unmarshal([]byte(`{"name":"tail_log","type":"shell","description":"Tail a log.",
	  "params":{"type":"object","additionalProperties":false,"required":["log"],"properties":{
	    "log":{"type":"string","enum":["app","errors"]},
	    "lines":{"type":"integer","minimum":1,"maximum":500,"default":50},
	    "follow":{"type":"boolean"},
	    "grep":{"type":"array","items":{"type":"string","pattern":"^[a-z ]{1,20}$","maxLength":20},"maxItems":3},
	    "note":{"type":"string","pattern":"^(?s:.*)$","maxLength":40}}},
	  "args":["{log}"],"dry_run":{"args":["--dry"]}}`), &def); err != nil {
		t.Fatal(err)
	}
	if _, err := rm.st.SaveScript(def, []byte("tail\n"), store.ScriptEdit{}); err != nil {
		t.Fatal(err)
	}
	rm.login(testPassword)
	expect(t, rm.do(req{method: "GET", path: "/scripts/tail_log"}), 200, `href="/run/tail_log"`)
	expect(t, rm.do(req{method: "GET", path: "/run/tail_log?connection=web-1"}), 200, `<option value="web-1" selected>`,
		`<option value="errors">`, `type="number" id="p-lines" name="p_lines" inputmode="numeric" min="1" max="500"`, `name="dry_run"`,
		"Default 50.", "One item per line.")
	expect(t, rm.do(req{method: "GET", path: "/run/nope"}), 404)

	rm.tools.result = `{"target":"web-1","ok":true,"stdout":"hello <world>"}`
	form := url.Values{"connection": {"web-1"}, "p_log": {"errors"}, "p_lines": {"20"}, "p_follow": {"false"},
		"p_grep": {"a b\r\n\r\n c "}, "p_note": {""}, "dry_run": {"1"}}
	expect(t, rm.ran("/run/tail_log", form), 200, "Result", "dry run", "hello &lt;world&gt;", `<h3>stdout</h3>`,
		"What the agent saw", `<span class="state">exit 0</span>`, `<option value="errors" selected>`, `value="20"`, `id="f-dry_run" name="dry_run" value="1" checked`)
	call := rm.tools.calls[len(rm.tools.calls)-1]
	got, _ := json.Marshal(call.Params)
	if call.Tool != "tail_log" || call.Connection != "web-1" || !call.DryRun ||
		string(got) != `{"follow":false,"grep":["a b","c"],"lines":20,"log":"errors"}` {
		t.Fatalf("ran %+v %s", call, got)
	}
	form.Set("p_lines", "many")
	expect(t, rm.ran("/run/tail_log", form), 200, "lines is a whole number", `value="many"`)
	form.Set("p_lines", "")
	form.Set("connection", "elsewhere")
	expect(t, rm.ran("/run/tail_log", form), 200, "Choose a connection")
	if len(rm.tools.calls) != 1 {
		t.Fatalf("refused forms ran: %d calls", len(rm.tools.calls))
	}

	// A built-in's root is a choice of its connections' roots.
	expect(t, rm.do(req{method: "GET", path: "/run/read_file"}), 200, `<option value="logs">`)
	expect(t, rm.do(req{method: "GET", path: "/builtins/read_file"}), 200, `href="/run/read_file"`)
	rm.tools.isErr, rm.tools.result = true, `{"error":{"code":"not_found"}}`
	expect(t, rm.ran("/run/read_file", url.Values{"connection": {"web-1"}, "p_root": {"logs"}, "p_path": {"syslog"}}), 200, "state err", "not_found")
}

// ran posts a run, checks it answers 303 to a result page, and gets that
// page.
func (h *harness) ran(path string, form url.Values) *httptest.ResponseRecorder {
	h.t.Helper()
	w := h.post(path, form)
	loc := w.Header().Get("Location")
	if w.Code != http.StatusSeeOther || !regexp.MustCompile(`^`+regexp.QuoteMeta(path)+`\?ran=run_[0-9a-f]{32}$`).MatchString(loc) {
		h.t.Fatalf("POST %s: %d %q", path, w.Code, loc)
	}
	return h.do(req{method: "GET", path: loc})
}

func TestAuditPage(t *testing.T) {
	rm := setupRemote(t, true)
	old := auditWait
	auditWait = 50 * time.Millisecond
	t.Cleanup(func() { auditWait = old })
	rm.login(testPassword) // record 1, the sign-in
	log := audit.NewLog(rm.ring.Handler(slog.NewTextHandler(io.Discard, nil)))
	agent := audit.Actor{Name: "agent", Kind: "agent", Via: audit.ViaMCP}
	log.Record(audit.Event{Type: audit.ToolCall, Actor: agent, Tool: "uptime", Target: "web-1", Attrs: []any{"duration_ms", int64(12), "request_id", "r1"}})
	log.Record(audit.Event{Type: audit.ToolCall, Actor: agent, Tool: "tail_log", Target: "web-2", Err: errors.New("timed out <x>")})

	w := rm.do(req{method: "GET", path: "/audit"})
	expect(t, w, 200, `hx-get="/audit/wait?after=3"`, `hx-trigger="load"`, "12 ms", "request_id=r1", "timed out &lt;x&gt;", `aria-current="page"`)
	if b := w.Body.String(); strings.Index(b, "tail_log") > strings.Index(b, "uptime") {
		t.Fatal("not newest first")
	}
	w = rm.do(req{method: "GET", path: "/audit?tool=uptime"})
	expect(t, w, 200, `hx-get="/audit/wait?after=3&amp;tool=uptime"`)
	if strings.Contains(w.Body.String(), "tail_log") {
		t.Fatal("filter ignored")
	}

	// A poll with nothing new answers with only the next poll.
	w = rm.do(req{method: "GET", path: "/audit/wait?after=3", header: map[string]string{"HX-Request": "true"}})
	expect(t, w, 200, `hx-get="/audit/wait?after=3"`)
	if strings.Contains(w.Body.String(), "<!doctype") || strings.Contains(w.Body.String(), "uptime") {
		t.Fatalf("poll answered with:\n%s", w.Body)
	}
	// A poll that sees a new record returns it.
	auditWait = 2 * time.Second
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- rm.do(req{method: "GET", path: "/audit/wait?after=3", header: map[string]string{"HX-Request": "true"}})
	}()
	time.Sleep(20 * time.Millisecond)
	log.Record(audit.Event{Type: "connection_create", Actor: audit.Actor{Name: audit.Owner, Via: audit.ViaWeb}, Target: "web-3"})
	select {
	case w = <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the poll did not answer")
	}
	expect(t, w, 200, `hx-get="/audit/wait?after=4"`, "connection_create", `<a href="/connections/web-3"><code>web-3</code></a>`, "via=web")
	// The type filter takes a type, or the word its types start with.
	w = rm.do(req{method: "GET", path: "/audit?type=connection"})
	expect(t, w, 200, "connection_create", `href="/audit">event: connection <span`)
	if strings.Contains(w.Body.String(), "tail_log") {
		t.Fatal("the type filter let a tool call through")
	}
	expect(t, rm.do(req{method: "GET", path: "/audit/wait?after=x"}), 400)
}

// TestRemotePagesHaveNoInlineScript renders the connection, credential,
// token, run and audit pages, refusals included, through the inline-script
// check.
func TestRemotePagesHaveNoInlineScript(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	pk := newHostKey(t)
	rm.connection("web-1", pk)
	rm.keys.set("web-1.example.com:22", pk)
	if _, _, err := rm.st.CreateToken(store.Token{Name: "agent", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := rm.st.TripBreaker("web-1", "refused", 0); err != nil {
		t.Fatal(err)
	}
	rm.tr.TestFunc = func(context.Context, store.Connection) (wire.TestReport, error) {
		return wire.TestReport{RunnerStatus: wire.RunnerNone, Probe: &protocol.Probe{}}, nil
	}
	rm.login(testPassword)
	pages := map[string]string{}
	for _, p := range []string{"/vault", "/connections", "/connections/new", "/connections/import", "/connections/web-1", "/connections/web-1/settings", "/connections/web-1/tools", "/connections/web-1/activity",
		"/credentials", "/credentials/new", "/credentials/import", "/credentials/key", "/tokens", "/tokens/new", "/tokens/agent",
		"/run/uptime", "/run/read_file", "/audit"} {
		pages[p] = rm.do(req{method: "GET", path: p}).Body.String()
	}
	pages["host key step"] = rm.post("/connections", url.Values{"name": {"web-2"}, "host": {"web-1.example.com"}, "user": {"deploy"}, "credential": {"key"}}).Body.String()
	pages["test report"] = rm.post("/connections/web-1/test", nil).Body.String()
	pages["rekey"] = rm.post("/connections/web-1/rekey", nil).Body.String()
	pages["token created"] = rm.post("/tokens", url.Values{"name": {"new"}, "conn:web-1": {"allow"}, "all_tools": {"1"}, "expires": {"never"}}).Body.String()
	pages["run result"] = rm.ran("/run/uptime", url.Values{"connection": {"web-1"}}).Body.String()
	pages["export refused"] = rm.post("/credentials/export", url.Values{"passphrase": {"a"}, "confirm": {"b"}}).Body.String()
	pages["import refused"] = rm.upload("/credentials/import", nil, "", "").Body.String()
	rm.srv.cfg.Owner.Vault.Set(nil)
	pages["vault sealed"] = rm.do(req{method: "GET", path: "/vault"}).Body.String()
	for name, body := range pages {
		if !strings.Contains(body, "<!doctype html>") {
			t.Fatalf("%s: not a page:\n%s", name, body)
		}
		checkNoInline(t, name, body)
	}
}
