package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"
	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

type fakeTools struct {
	last api.ToolRun
	tool string
	next api.ToolRunner // when set, calls go here instead
}

func (f *fakeTools) RunAsOwner(ctx context.Context, tool, connection string, params map[string]json.RawMessage, dryRun bool) (bool, json.RawMessage, error) {
	if f.next != nil {
		return f.next.RunAsOwner(ctx, tool, connection, params, dryRun)
	}
	f.tool, f.last = tool, api.ToolRun{Connection: connection, Params: params, DryRun: dryRun}
	if tool == "boom" {
		return true, json.RawMessage(`{"target":"web-1","ok":false,"exit_code":3,"stdout":"","stderr":"bad things","untrusted_content":true}`), nil
	}
	return false, json.RawMessage(`{"target":"web-1","ok":true,"exit_code":0,"stdout":"hello\n","untrusted_content":true}`), nil
}

type harness struct {
	t      *testing.T
	url    string
	owner  string
	st     *store.Store
	tools  *fakeTools
	fp     string
	ring   *audit.Ring
	config string
	dir    string
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	h, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitVault(h); err != nil {
		t.Fatal(err)
	}
	vs := &vault.State{}
	vs.Set(k)
	_, owner, err := st.CreateToken(store.Token{Name: "owner", Kind: store.TokenOwner})
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _ := sshkey.Generate("")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hostKey.Public))
	tools := &fakeTools{}
	ring := audit.NewRing(100)
	srv := httptest.NewServer((&api.Server{Store: st, Vault: vs, Transport: &fake.Transport{}, Tools: tools, Audit: ring,
		FetchHostKey: func(context.Context, string, int) (ssh.PublicKey, error) { return pub, nil }}).Handler())
	t.Cleanup(srv.Close)
	hs := &harness{t: t, url: srv.URL, owner: owner, st: st, tools: tools, fp: ssh.FingerprintSHA256(pub), ring: ring,
		config: t.TempDir(), dir: t.TempDir()}
	hs.ok("login --server "+srv.URL+" --token-stdin", owner+"\n")
	return hs
}

// run executes the CLI with args split on spaces and stdin.
func (h *harness) run(args, stdin string) (code int, stdout, stderr string) {
	h.t.Helper()
	return h.runArgs(strings.Fields(args), stdin)
}

func (h *harness) runArgs(args []string, stdin string) (int, string, string) {
	h.t.Helper()
	env := toolkit.NewTestEnv("", h.config, "tester")
	_ = env.Set("XDG_CONFIG_HOME", h.config)
	rt, err := toolkit.NewRuntime(toolkit.WithRuntimeEnv(env))
	if err != nil {
		h.t.Fatal(err)
	}
	var out, errb bytes.Buffer
	a := &App{Version: "test", RT: rt, In: strings.NewReader(stdin), Out: &out, Err: &errb}
	code := Run(context.Background(), a, args)
	return code, out.String(), errb.String()
}

func (h *harness) ok(args, stdin string) string {
	h.t.Helper()
	code, out, errs := h.run(args, stdin)
	if code != 0 {
		h.t.Fatalf("airlock %s: exit %d\nstdout: %s\nstderr: %s", args, code, out, errs)
	}
	return out
}

func (h *harness) fails(args, stdin string, want int, wantErr string) {
	h.t.Helper()
	code, out, errs := h.run(args, stdin)
	if code != want || !strings.Contains(errs, wantErr) {
		h.t.Fatalf("airlock %s: exit %d (want %d)\nstdout: %s\nstderr: %s\nwant stderr containing %q", args, code, want, out, errs, wantErr)
	}
}

func (h *harness) file(name, content string) string {
	h.t.Helper()
	p := filepath.Join(h.dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		h.t.Fatal(err)
	}
	return p
}

const uptimeDef = `{"name": "uptime", "type": "shell", "description": "Load averages.",
  "params": {"type": "object", "additionalProperties": false, "properties": {}}}`

func TestLoginStatusWhoami(t *testing.T) {
	h := newHarness(t)
	if out := h.ok("status", ""); !strings.Contains(out, "unsealed") && !strings.Contains(out, "vault") {
		t.Fatalf("status: %s", out)
	}
	h.ok("whoami", "")
	st, err := os.Stat(filepath.Join(h.config, "airlock", "session.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("session file: %v %v", st, err)
	}
	h.ok("logout", "")
	h.fails("status", "", ExitError, "not logged in")
	h.fails("login --server "+h.url+" --token-stdin", "alo_wrong\n", ExitError, "")
}

func TestScriptLifecycle(t *testing.T) {
	h := newHarness(t)
	def := h.file("uptime.json", uptimeDef)
	body := h.file("uptime.sh", "uptime\n")
	h.ok("script validate --def "+def+" --body "+body, "")
	h.fails("script validate --def "+def+" --body "+h.file("nul.sh", "a\x00b"), "", ExitError, "NUL")
	h.fails("script create uptime", "", ExitUsage, "--type is required")
	h.fails("script create uptime --type shell", "", ExitUsage, "needs a terminal")
	h.ok("script create uptime --def "+def+" --body "+body+" --note first", "")
	h.fails("script create uptime --def "+def+" --body "+body, "", ExitError, "")

	body2 := h.file("uptime2.sh", "uptime\nfree -m\n")
	h.ok("script update uptime --body "+body2, "")
	if _, errs := h.okErr("script update uptime --body " + body2); !strings.Contains(errs, "unchanged") {
		t.Fatalf("identical save: %s", errs)
	}
	if out := h.ok("script list", ""); !strings.Contains(out, "uptime") || !strings.Contains(out, "v2/2") {
		t.Fatalf("list: %s", out)
	}
	if out := h.ok("script history uptime", ""); !strings.Contains(out, "first") {
		t.Fatalf("history: %s", out)
	}
	diff := h.ok("script diff uptime --from 1 --to 2", "")
	if !strings.Contains(diff, "+free -m") || !strings.Contains(diff, "--- uptime@1") {
		t.Fatalf("diff:\n%s", diff)
	}
	if out := h.ok("script show uptime --version 1", ""); strings.Contains(out, "free") {
		t.Fatalf("show v1: %s", out)
	}
	h.ok("script rollback uptime --to 1", "")
	var v api.ScriptView
	if err := json.Unmarshal([]byte(h.ok("--json script show uptime", "")), &v); err != nil || v.Current != 1 || v.Version.Body != "uptime\n" {
		t.Fatalf("after rollback: %+v %v", v, err)
	}

	exp := filepath.Join(h.dir, "export")
	h.ok("script export --dir "+exp, "")
	got, err := os.ReadFile(filepath.Join(exp, "tools", "uptime", "script"))
	if err != nil || string(got) != "uptime\n" {
		t.Fatalf("exported body %q %v", got, err)
	}
	if err := os.WriteFile(filepath.Join(exp, "tools", "uptime", "script"), []byte("uptime -p\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.ok("script import --dir "+exp, "")
	if err := json.Unmarshal([]byte(h.ok("--json script show uptime", "")), &v); err != nil || v.Version.Body != "uptime -p\n" || v.Current != 3 {
		t.Fatalf("after import: %+v %v", v, err)
	}
	h.ok("script delete uptime", "")
	h.fails("script show uptime", "", ExitNotFound, "")
	h.ok("script import --dir "+exp, "")
	h.ok("script show uptime", "")

	if out := h.ok("script types", ""); !strings.Contains(out, "python") {
		t.Fatalf("types: %s", out)
	}
	h.fails("script show Bad", "", ExitUsage, "must match")
	h.fails("script list extra", "", ExitUsage, "unexpected argument")
}

func (h *harness) okErr(args string) (string, string) {
	h.t.Helper()
	code, out, errs := h.run(args, "")
	if code != 0 {
		h.t.Fatalf("airlock %s: exit %d: %s", args, code, errs)
	}
	return out, errs
}

func TestGroupsConnectionsTokens(t *testing.T) {
	h := newHarness(t)
	h.ok("script create uptime --def "+h.file("d.json", uptimeDef)+" --body "+h.file("b.sh", "uptime\n"), "")
	pub := h.ok("credential generate web-key", "")
	if !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("generate printed %q", pub)
	}
	h.ok("credential add-password db --user app --password-stdin", "s3cret\n")
	h.fails("credential add-password db2 --user app", "", ExitUsage, "--password-stdin")
	if out := h.ok("credential show db", ""); strings.Contains(out, "s3cret") {
		t.Fatal("password shown")
	}

	h.ok("group create base --script uptime --builtin read_file", "")
	h.ok("group update base --remove-builtin read_file --add-builtin list_dir", "")
	h.fails("group update base --remove-script nope", "", ExitUsage, "not set")
	var g store.Group
	_ = json.Unmarshal([]byte(h.ok("--json group show base", "")), &g)
	if len(g.Builtins) != 1 || g.Builtins[0] != "list_dir" {
		t.Fatalf("group: %+v", g)
	}

	create := "connection create web-1 --host web1.example.com --user deploy --credential web-key --group base --label env=prod --root logs=/var/log"
	h.fails(create, "", ExitUsage, "--host-key-fingerprint")
	h.fails(create+" --host-key-fingerprint SHA256:nope", "", ExitError, "expected SHA256:nope")
	h.ok(create+" --host-key-fingerprint "+h.fp, "")
	c, err := h.st.GetConnection("web-1")
	if err != nil || c.HostKey == "" || c.Roots["logs"] != "/var/log" {
		t.Fatalf("connection %+v %v", c, err)
	}
	h.ok("connection update web-1 --set-label team=ops --unset-label env --add-tunnel-port 5432 --runner-mode ephemeral", "")
	if c, _ = h.st.GetConnection("web-1"); c.Labels["team"] != "ops" || c.Labels["env"] != "" || c.RunnerMode != "ephemeral" || c.TunnelPorts[0] != 5432 || c.HostKey == "" {
		t.Fatalf("after update: %+v", c)
	}
	h.fails("connection update web-1 --host web2.example.com", "", ExitUsage, "--host-key-fingerprint")
	if out := h.ok("connection list --label team=ops", ""); !strings.Contains(out, "web-1") {
		t.Fatalf("list by label: %s", out)
	}
	if out := h.ok("connection list --label team=dev", ""); strings.Contains(out, "web-1") {
		t.Fatalf("label filter ignored: %s", out)
	}
	h.ok("connection test web-1", "")
	h.ok("connection rekey-host web-1 --host-key-fingerprint "+h.fp, "")

	exp := filepath.Join(h.dir, "conns.json")
	h.ok("connection export --file "+exp, "")
	h.fails("connection export --file "+exp, "", ExitError, "")
	h.fails("connection import --file "+exp, "", ExitError, "exists")
	h.ok("connection import --file "+exp+" --replace", "")
	newConn := h.file("new.json", fmt.Sprintf(`[{"name":"web-2","host":"web2.example.com","user":"deploy","credential":"web-key","groups":["base"],"host_key_fingerprint":%q}]`, h.fp))
	h.ok("connection import --file "+newConn, "")
	if c, err := h.st.GetConnection("web-2"); err != nil || c.HostKey == "" || c.RunnerMode != store.RunnerKept {
		t.Fatalf("imported: %+v %v", c, err)
	}

	secret := strings.TrimSpace(h.ok("token create claude --connection web-1 --tool uptime --cidr 10.0.0.0/8 --rate 30/min --expires 30d", ""))
	if !strings.HasPrefix(secret, "alk_") {
		t.Fatalf("token secret %q", secret)
	}
	tok, err := h.st.LookupToken(secret)
	if err != nil || tok.RatePerMinute != 30 || tok.Expires.IsZero() {
		t.Fatalf("token %+v %v", tok, err)
	}
	h.fails("token create bad --cidr nope", "", ExitUsage, "CIDR")
	h.ok("token update claude --remove-tool uptime --all-tools true --set-label team=ops --rate none --expires never", "")
	tok, _ = h.st.GetToken("claude")
	if !tok.AllTools || len(tok.Tools) != 0 || tok.Labels["team"] != "ops" || tok.RatePerMinute != 0 || !tok.Expires.IsZero() {
		t.Fatalf("updated token %+v", tok)
	}
	if out := h.ok("token show claude", ""); strings.Contains(out, secret) {
		t.Fatal("secret shown")
	}
	h.ok("token revoke claude", "")
	h.fails("token show claude", "", ExitNotFound, "")

	h.fails("credential delete web-key", "", ExitError, "")
	h.fails("group delete base", "", ExitError, "")
	h.ok("connection delete web-1", "")
	h.ok("connection delete web-2", "")
	h.ok("group delete base", "")
	h.ok("credential delete web-key", "")
}

func TestCredentialImportExport(t *testing.T) {
	h := newHarness(t)
	k, _ := sshkey.Generate("test")
	h.file("keys/id_ed25519", string(k.Private))
	h.file("keys/db.pw", "hunter2hunter2\n")
	list := h.file("keys/creds.json", `[{"name":"web-key","type":"key","key_file":"id_ed25519"},
	  {"name":"db","type":"password","user":"app","password_file":"db.pw"}]`)
	out := h.ok("credential import --file "+list, "")
	if !strings.Contains(out, "created") {
		t.Fatalf("import: %s", out)
	}
	h.fails("credential import --file "+list, "", ExitError, "exists")
	if c, _ := h.st.GetCredential("web-key"); c.Fingerprint != k.Fingerprint {
		t.Fatalf("fingerprint %q want %q", c.Fingerprint, k.Fingerprint)
	}

	bundle := filepath.Join(h.dir, "creds.bundle")
	h.fails("credential export --file "+bundle+" --bundle-passphrase-stdin", "short\n", ExitUsage, "at least")
	h.ok("credential export --file "+bundle+" --bundle-passphrase-stdin", "a long bundle passphrase\n")
	st, err := os.Stat(bundle)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("bundle file %v %v", st, err)
	}
	raw, _ := os.ReadFile(bundle)
	if bytes.Contains(raw, []byte("hunter2")) || bytes.Contains(raw, k.Private[40:80]) {
		t.Fatal("bundle holds plaintext")
	}
	h.fails("credential import --file "+bundle+" --bundle-passphrase-stdin --replace", "wrong passphrase here\n", ExitError, "")
	out = h.ok("credential import --file "+bundle+" --bundle-passphrase-stdin --replace", "a long bundle passphrase\n")
	if strings.Count(out, "replaced") != 2 {
		t.Fatalf("bundle import: %s", out)
	}

	h.fails("credential add-key bad --file "+h.file("garbage", "nope"), "", ExitError, "not a usable private key")
}

func TestToolRun(t *testing.T) {
	h := newHarness(t)
	h.ok("credential add-password db --user app --password-stdin", "pw\n")
	h.ok("connection create web-1 --host w.example.com --user u --credential db --host-key-fingerprint "+h.fp, "")
	out := h.ok("tool run uptime --connection web-1 --param lines=50 --param log=errors --param name=\"50\" --dry-run", "")
	if out != "hello\n" {
		t.Fatalf("stdout %q", out)
	}
	p := h.tools.last.Params
	if string(p["lines"]) != "50" || string(p["log"]) != `"errors"` || string(p["name"]) != `"50"` || !h.tools.last.DryRun {
		t.Fatalf("params %s", mustJSON(p))
	}
	code, _, errs := h.run("tool run boom --connection web-1", "")
	if code != ExitError || !strings.Contains(errs, "bad things") || strings.Contains(errs, "airlock:") {
		t.Fatalf("error run: %d %q", code, errs)
	}
	h.fails("tool run uptime --connection nope", "", ExitNotFound, "")
	h.fails("tool run uptime", "", ExitUsage, "--connection")
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestEditDocRoundTrip(t *testing.T) {
	var def spec.Definition
	if err := json.Unmarshal([]byte(uptimeDef), &def); err != nil {
		t.Fatal(err)
	}
	doc, err := editDoc(def, "echo hi\n# not a comment to strip\n", "bad thing\nsecond line")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "# ERROR: second line") {
		t.Fatalf("error not shown:\n%s", doc)
	}
	d2, body, err := parseEditDoc(doc)
	if err != nil || d2.Name != "uptime" || body != "echo hi\n# not a comment to strip\n" {
		t.Fatalf("round trip: %+v %q %v", d2, body, err)
	}
	if _, _, err := parseEditDoc([]byte("  \n")); !errors.Is(err, errCancelled) {
		t.Fatalf("empty doc: %v", err)
	}
	if _, _, err := parseEditDoc([]byte(uptimeDef)); err == nil {
		t.Fatal("missing marker accepted")
	}
	if _, _, err := parseEditDoc([]byte(`{"name":"x","bogus":1}` + "\n" + bodyMarker + "\n")); err == nil {
		t.Fatal("unknown field accepted")
	}
	for _, typ := range spec.Types() {
		if _, ok := templates[typ]; !ok {
			t.Errorf("no template for type %s", typ)
		}
	}
}

func TestUnifiedDiff(t *testing.T) {
	if d := unifiedDiff("a", "b", "x\ny\n", "x\ny\n"); d != "" {
		t.Fatalf("no-change diff: %q", d)
	}
	a := "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n"
	b := "1\n2\nthree\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n"
	want := `--- a
+++ b
@@ -1,6 +1,6 @@
 1
 2
-3
+three
 4
 5
 6
@@ -10,3 +10,4 @@
 10
 11
 12
+13
`
	if d := unifiedDiff("a", "b", a, b); d != want {
		t.Fatalf("diff:\n%s\nwant:\n%s", d, want)
	}
	if d := unifiedDiff("a", "b", "x", "y"); !strings.Contains(d, `\ No newline at end of file`) {
		t.Fatalf("missing newline note: %q", d)
	}
}

func TestParsers(t *testing.T) {
	for in, want := range map[string]int{"60/min": 60, "2/s": 120, "120/h": 2, "15": 15} {
		if got, err := parseRate(in); err != nil || got != want {
			t.Errorf("parseRate(%q) = %d, %v", in, got, err)
		}
	}
	for _, bad := range []string{"x/min", "5/fortnight", "61/h", "-1"} {
		if _, err := parseRate(bad); err == nil {
			t.Errorf("parseRate(%q) accepted", bad)
		}
	}
	if got, _ := editList([]string{"a", "b"}, []string{"c", "a"}, []string{"b"}, "x"); strings.Join(got, ",") != "a,c" {
		t.Errorf("editList = %v", got)
	}
	if m, _ := editMap(map[string]string{"a": "1"}, nil, []string{"a"}, "x"); m != nil {
		t.Errorf("editMap emptied = %v", m)
	}
}

func TestUnifiedDiffEmptySide(t *testing.T) {
	if d := unifiedDiff("a", "b", "", "x\n"); !strings.Contains(d, "@@ -0,0 +1,1 @@") {
		t.Fatalf("insert into empty: %q", d)
	}
	if d := unifiedDiff("a", "b", "x\n", ""); !strings.Contains(d, "@@ -1,1 +0,0 @@") {
		t.Fatalf("delete all: %q", d)
	}
}

func TestUpdateNeedsChange(t *testing.T) {
	h := newHarness(t)
	h.ok("token create t1 --all-tools", "")
	h.fails("--json token update t1", "", ExitUsage, "nothing to change")
	h.fails("group update g1", "", ExitUsage, "nothing to change")
}

func TestBlockedConnections(t *testing.T) {
	h := newHarness(t)
	h.ok("credential add-password db --user app --password-stdin", "pw\n")
	h.ok("connection create web-1 --host w.example.com --user u --credential db --host-key-fingerprint "+h.fp, "")
	if out := h.ok("connection list", ""); !strings.Contains(out, "STATE") || !strings.Contains(out, " ok") {
		t.Fatalf("list before: %s", out)
	}
	if _, errs := h.okErr("connection unblock web-1"); !strings.Contains(errs, "not blocked") {
		t.Fatalf("unblock of an unblocked connection: %s", errs)
	}
	h.fails("connection unblock nope", "", ExitNotFound, "")

	if _, _, err := h.st.TripBreaker("web-1", "login rejected", time.Hour); err != nil {
		t.Fatal(err)
	}
	if out := h.ok("connection list", ""); !strings.Contains(out, "blocked until") {
		t.Fatalf("list blocked: %s", out)
	}
	if out := h.ok("connection show web-1", ""); !strings.Contains(out, "login rejected") || !strings.Contains(out, "airlock connection unblock web-1") {
		t.Fatalf("show blocked: %s", out)
	}
	if out := h.ok("status", ""); !strings.Contains(out, "blocked:      web-1") || strings.Contains(out, "breaker") {
		t.Fatalf("status: %s", out)
	}
	var v connectionView
	if err := json.Unmarshal([]byte(h.ok("--json connection show web-1", "")), &v); err != nil || v.Blocked == nil || v.Name != "web-1" {
		t.Fatalf("json show: %+v %v", v, err)
	}
	if _, errs := h.okErr("connection unblock web-1"); !strings.Contains(errs, "unblocked web-1") {
		t.Fatalf("unblock: %s", errs)
	}
	if out := h.ok("connection list", ""); strings.Contains(out, "blocked") {
		t.Fatalf("still blocked: %s", out)
	}
	h.fails("breaker list", "", ExitUsage, "")
}

func TestAuditTail(t *testing.T) {
	h := newHarness(t)
	// Tool runs go through a real gateway whose audit log feeds the ring.
	tr := &fake.Transport{}
	gw := gateway.New(gateway.Config{Store: h.st, Transport: tr,
		Audit: slog.New(h.ring.Handler(slog.NewJSONHandler(io.Discard, nil))).With("log", "audit")})
	t.Cleanup(gw.Close)
	h.tools.next = gw

	def := `{"name": "say_hi", "type": "shell", "description": "Hi.", "params": {"type": "object", "additionalProperties": false, "properties": {}}}`
	for name, body := range map[string]string{"def.json": def, "body.sh": "echo hi\n"} {
		if err := os.WriteFile(filepath.Join(h.dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h.ok("script create say_hi --type shell --def "+filepath.Join(h.dir, "def.json")+" --body "+filepath.Join(h.dir, "body.sh"), "")
	h.ok("credential generate k1", "")
	h.ok("group create g1 --script say_hi", "")
	for _, c := range []string{"web-1", "web-2"} {
		h.ok("connection create "+c+" --host "+c+".example.com --user u --credential k1 --group g1 --host-key-fingerprint "+h.fp, "")
	}
	h.ok("tool run say_hi --connection web-1", "")
	h.ok("tool run say_hi --connection web-2", "")
	tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{}, errors.New("boom")
	}
	h.run("tool run say_hi --connection web-2", "")

	out := h.ok("audit tail", "")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "TIME") {
		t.Fatalf("audit tail:\n%s", out)
	}
	if f := strings.Fields(lines[3]); len(f) < 8 || f[2] != "owner" || f[3] != "say_hi" || f[4] != "web-2" || f[5] != "no" || f[7] != "boom" {
		t.Fatalf("last line %q", lines[3])
	}
	out = h.ok("audit tail --connection web-1 --json", "")
	if n := strings.Count(out, "\n"); n != 1 || !strings.Contains(out, `"target":"web-1"`) {
		t.Fatalf("json filter:\n%s", out)
	}
	out = h.ok("audit tail --limit 1", "")
	if n := strings.Count(out, "\n"); n != 2 {
		t.Fatalf("limit 1:\n%s", out)
	}
	if code, _, _ := h.run("audit tail --limit 0", ""); code != ExitUsage {
		t.Fatalf("--limit 0 exit %d", code)
	}
}
