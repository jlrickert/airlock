package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/bundle"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

type env struct {
	t      *testing.T
	tr     *fake.Transport
	srv    *httptest.Server
	st     *store.Store
	vs     *vault.State
	secret string // vault secret
	owner  string
	agent  string
	audit  *slog.Logger // records into the server's audit ring
	ring   *audit.Ring
}

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	key := vault.GenerateKey()
	h, k, err := vault.Init(vault.ParseSecret([]byte(key)))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.InitVault(h); err != nil {
		t.Fatal(err)
	}
	vs := &vault.State{}
	vs.Set(k)
	_, ownerSecret, err := st.CreateToken(store.Token{Name: "owner", Kind: store.TokenOwner})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := st.CreateToken(store.Token{Name: "agent", Kind: store.TokenAgent, Tools: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _ := sshkey.Generate("")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hostKey.Public))
	tr := &fake.Transport{}
	ring := audit.NewRing(100)
	records := ring.Handler(slog.NewJSONHandler(io.Discard, nil))
	srv := httptest.NewServer((&Server{Owner: &owner.Service{Store: st, Vault: vs, Transport: tr, FetchHostKey: func(_ context.Context, host string, _ int) (ssh.PublicKey, error) {
		if host == "down.example.com" {
			return nil, fmt.Errorf("%w: refused", transport.ErrUnreachable)
		}
		return pub, nil
	}, Audit: audit.NewLog(records)}, Records: ring}).Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, tr: tr, srv: srv, st: st, vs: vs, secret: key, owner: ownerSecret, agent: agent,
		audit: slog.New(records), ring: ring}
}

// do sends a request as the owner and decodes the response into out.
func (e *env) do(method, path string, body any, wantStatus int, out any) {
	e.t.Helper()
	e.doAs(e.owner, method, path, body, wantStatus, out)
}

func (e *env) doAs(token, method, path string, body any, wantStatus int, out any) {
	e.t.Helper()
	var rd io.Reader
	if s, ok := body.(string); ok {
		rd = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+wire.Prefix+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		e.t.Fatalf("%s %s: status %d, want %d: %s", method, path, resp.StatusCode, wantStatus, data)
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			e.t.Fatalf("decode %s: %v", data, err)
		}
	}
}

const scriptJSON = `{"definition": {"name": "uptime", "type": "shell", "description": "Load averages.",
  "params": {"type": "object", "additionalProperties": false, "properties": {}}},
  "body": "uptime\n", "note": "first"}`

func TestAuth(t *testing.T) {
	e := setup(t)
	e.doAs("", "GET", "/status", nil, http.StatusUnauthorized, nil)
	e.doAs("alo_nope", "GET", "/status", nil, http.StatusUnauthorized, nil)
	e.doAs(e.agent, "GET", "/status", nil, http.StatusUnauthorized, nil)
	e.do("GET", "/status", nil, http.StatusOK, nil)
	e.do("GET", "/nothing", nil, http.StatusNotFound, nil)
	e.doAs("", "GET", "/nothing", nil, http.StatusUnauthorized, nil)
}

func TestScriptsFlow(t *testing.T) {
	e := setup(t)
	var v wire.ScriptView
	e.do("POST", "/scripts", scriptJSON, http.StatusCreated, &v)
	if v.Current != 1 || v.Version.Body != "uptime\n" {
		t.Fatalf("%+v", v)
	}
	e.do("POST", "/scripts", scriptJSON, http.StatusConflict, nil)

	upd := strings.Replace(scriptJSON, `uptime\n`, `uptime -p\n`, 1)
	e.do("PUT", "/scripts/uptime", upd, http.StatusOK, &v)
	if v.Current != 2 {
		t.Fatalf("after update: %+v", v)
	}
	e.do("PUT", "/scripts/other", upd, http.StatusBadRequest, nil)

	var hist []wire.ScriptVersion
	e.do("GET", "/scripts/uptime/history", nil, http.StatusOK, &hist)
	if len(hist) != 2 || hist[0].Body != "" {
		t.Fatalf("history: %+v", hist)
	}
	e.do("GET", "/scripts/uptime?version=1", nil, http.StatusOK, &v)
	if v.Version.Body != "uptime\n" || v.Current != 2 {
		t.Fatalf("version 1: %+v", v)
	}
	e.do("POST", "/scripts/uptime/rollback", wire.RollbackRequest{Version: 1}, http.StatusOK, &v)
	if v.Current != 1 {
		t.Fatalf("rollback: %+v", v)
	}
	var list []wire.ScriptSummary
	e.do("GET", "/scripts", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].Type != "shell" {
		t.Fatalf("list: %+v", list)
	}

	// Validation errors carry the problems.
	var er map[string]wire.Error
	bad := strings.Replace(scriptJSON, `"type": "shell"`, `"type": "cobol"`, 1)
	e.do("POST", "/scripts/validate", bad, http.StatusBadRequest, &er)
	if er["error"].Code != wire.CodeInvalid || len(er["error"].Problems) == 0 {
		t.Fatalf("validate: %+v", er)
	}
	e.do("POST", "/scripts/validate", scriptJSON, http.StatusOK, nil)
	reserved := strings.Replace(scriptJSON, `"name": "uptime"`, `"name": "read_file"`, 1)
	e.do("POST", "/scripts", reserved, http.StatusBadRequest, nil)

	// Unknown fields and trailing data are refused.
	e.do("POST", "/scripts", `{"definition": {}, "body": "", "extra": 1}`, http.StatusBadRequest, nil)
	e.do("POST", "/scripts", scriptJSON+"{}", http.StatusBadRequest, nil)

	var types []wire.ScriptType
	e.do("GET", "/script-types", nil, http.StatusOK, &types)
	if types[len(types)-1].Type != "custom" {
		t.Fatalf("types: %+v", types)
	}
}

func TestResourcesFlow(t *testing.T) {
	e := setup(t)
	e.do("POST", "/scripts", scriptJSON, http.StatusCreated, nil)

	var cred store.Credential
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "web-key", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, &cred)
	if !strings.HasPrefix(cred.PublicKey, "ssh-ed25519 ") {
		t.Fatalf("credential: %+v", cred)
	}
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "web-key", Kind: store.CredentialSSHKey, Generate: true}, http.StatusConflict, nil)
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "plaintext-marker-pw"}, http.StatusCreated, nil)
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "x", Kind: store.CredentialSSHKey, PrivateKey: "garbage"}, http.StatusBadRequest, nil)

	conn := store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "web-key",
		Tags: []string{"prod"}}
	e.do("POST", "/connections", conn, http.StatusCreated, nil)
	conn.Port = 2222
	conn.Tags = []string{"staging"}
	conn.Services = map[string]store.Service{"sql": {Port: 5432, MaxDuration: spec.Duration(200 * time.Hour)}}
	e.do("PUT", "/connections/web-1", conn, http.StatusBadRequest, nil)
	conn.Services = map[string]store.Service{"sql": {Port: 5432, IdleTimeout: spec.Duration(3 * time.Hour), MaxDuration: spec.Duration(72 * time.Hour)}}
	var got store.Connection
	e.do("PUT", "/connections/web-1", conn, http.StatusOK, &got)
	if got.Port != 2222 || got.RunnerMode != store.RunnerKept ||
		got.Services["sql"].IdleTimeout != spec.Duration(3*time.Hour) || got.Services["sql"].MaxDuration != spec.Duration(72*time.Hour) {
		t.Fatalf("connection: %+v", got)
	}
	var raw struct {
		Services map[string]map[string]any `json:"services"`
	}
	e.do("GET", "/connections/web-1", nil, http.StatusOK, &raw)
	if s := raw.Services["sql"]; s["idle_timeout"] != "3h" || s["max_duration"] != "72h" {
		t.Fatalf("service JSON: %v", s)
	}
	var cs []store.Connection
	e.do("GET", "/connections?tag=prod", nil, http.StatusOK, &cs)
	if len(cs) != 0 {
		t.Fatalf("tag filter: %+v", cs)
	}
	e.do("GET", "/connections?tag=prod&tag=staging", nil, http.StatusOK, &cs)
	if len(cs) != 1 {
		t.Fatalf("tag filter: %+v", cs)
	}
	var tags []store.TagUse
	e.do("GET", "/tags", nil, http.StatusOK, &tags)
	byTag := map[string]store.TagUse{}
	for _, u := range tags {
		byTag[u.Tag] = u
	}
	if u := byTag["staging"]; len(u.Connections) != 1 || u.Auto {
		t.Fatalf("tag staging: %+v", u)
	}
	if u := byTag["builtin"]; !u.Auto || len(u.Tools) == 0 || len(u.Connections) != 0 {
		t.Fatalf("tag builtin: %+v", u)
	}

	var tc wire.TokenCreated
	e.do("POST", "/tokens", store.Token{Name: "claude", Connections: store.Scope{Tags: []string{"staging"}}, Tools: store.Scope{Names: []string{"uptime"}}}, http.StatusCreated, &tc)
	if !strings.HasPrefix(tc.Secret, store.AgentPrefix) || tc.Token.Kind != store.TokenAgent {
		t.Fatalf("token: %+v", tc)
	}
	// Neither the hash of a token's secret nor a sealed credential is in
	// what the API returns.
	for _, path := range []string{"/tokens", "/tokens/claude", "/credentials", "/credentials/web-key"} {
		var raw json.RawMessage
		e.do("GET", path, nil, http.StatusOK, &raw)
		if bytes.Contains(raw, []byte(`"hash"`)) || bytes.Contains(raw, []byte(`"sealed"`)) {
			t.Fatalf("%s exposes stored secrets: %s", path, raw)
		}
	}
	var tk store.Token
	e.do("PUT", "/tokens/claude", store.Token{Connections: store.Scope{All: true, DenyTags: []string{"prod"}}, Tools: store.Scope{Tags: []string{"db"}, DenyTags: []string{"writes"}}}, http.StatusOK, &tk)
	if !tk.Connections.All || len(tk.Connections.Tags) != 0 || tk.Connections.DenyTags[0] != "prod" || tk.Tools.Tags[0] != "db" || tk.Tools.DenyTags[0] != "writes" || len(tk.Tools.Names) != 0 {
		t.Fatalf("tool tags: %+v", tk)
	}
	// Without a gateway there is nothing to resolve the tools with.
	e.do("GET", "/tokens/claude/tools", nil, http.StatusBadRequest, nil)
	tk = store.Token{}
	e.do("PUT", "/tokens/claude", store.Token{Tools: store.Scope{All: true}}, http.StatusOK, &tk)
	if !tk.Tools.All || tk.Connections.All || len(tk.Connections.DenyTags) != 0 {
		t.Fatalf("token update: %+v", tk)
	}
	// The agent token still cannot reach the API.
	e.doAs(tc.Secret, "GET", "/tokens", nil, http.StatusUnauthorized, nil)

	e.do("DELETE", "/credentials/web-key", nil, http.StatusConflict, nil)
	e.do("DELETE", "/connections/web-1", nil, http.StatusNoContent, nil)
	e.do("DELETE", "/tokens/claude", nil, http.StatusNoContent, nil)
	e.do("GET", "/tokens/claude", nil, http.StatusNotFound, nil)

	var st wire.Status
	e.do("GET", "/status", nil, http.StatusOK, &st)
	if st.Scripts != 1 || st.Credentials != 2 || st.Connections != 0 || st.Vault.Sealed {
		t.Fatalf("status: %+v", st)
	}
}

func TestVaultSealedAndUnlock(t *testing.T) {
	e := setup(t)
	e.vs.Set(nil)
	var er map[string]wire.Error
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "u", Password: "p"}, http.StatusServiceUnavailable, &er)
	if er["error"].Code != wire.CodeSealed {
		t.Fatalf("%+v", er)
	}
	e.do("POST", "/vault/unlock", wire.UnlockRequest{Secret: vault.GenerateKey()}, http.StatusForbidden, nil)
	var vs wire.VaultStatus
	e.do("POST", "/vault/unlock", wire.UnlockRequest{Secret: e.secret}, http.StatusOK, &vs)
	if vs.Sealed || !vs.Initialized {
		t.Fatalf("%+v", vs)
	}
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "u", Password: "p"}, http.StatusCreated, nil)
}

// Wrong vault secrets are limited, as in the GUI: each one costs a slow
// key derivation.
func TestVaultUnlockLimited(t *testing.T) {
	e := setup(t)
	e.vs.Set(nil)
	for range passwd.MaxFailures {
		e.do("POST", "/vault/unlock", wire.UnlockRequest{Secret: vault.GenerateKey()}, http.StatusForbidden, nil)
	}
	e.do("POST", "/vault/unlock", wire.UnlockRequest{Secret: e.secret}, http.StatusTooManyRequests, nil)
	if !e.vs.Sealed() {
		t.Fatal("unlocked past the limit")
	}
}

func TestRemoteEndpoints(t *testing.T) {
	e := setup(t)
	var hk wire.HostKey
	e.do("POST", "/hostkeys", wire.HostKeyRequest{Host: "web-1.example.com"}, http.StatusOK, &hk)
	if !strings.HasPrefix(hk.HostKey, "ssh-ed25519 ") || !strings.HasPrefix(hk.Fingerprint, "SHA256:") {
		t.Fatalf("%+v", hk)
	}
	var er map[string]wire.Error
	e.do("POST", "/hostkeys", wire.HostKeyRequest{Host: "down.example.com"}, http.StatusBadGateway, &er)
	if er["error"].Code != wire.CodeUnreachable {
		t.Fatalf("%+v", er)
	}

	e.do("POST", "/credentials", wire.CredentialCreate{Name: "k", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, nil)
	e.do("POST", "/connections", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "u", Credential: "k", HostKey: hk.HostKey}, http.StatusCreated, nil)
	var rep wire.TestReport
	e.do("POST", "/connections/web-1/test", nil, http.StatusOK, &rep)
	if rep.Connection != "web-1" {
		t.Fatalf("%+v", rep)
	}
	e.tr.TestFunc = func(context.Context, store.Connection) (wire.TestReport, error) {
		return wire.TestReport{}, fmt.Errorf("%w: denied", transport.ErrAuth)
	}
	e.do("POST", "/connections/web-1/test", nil, http.StatusBadGateway, &er)
	if er["error"].Code != wire.CodeAuthFailed {
		t.Fatalf("%+v", er)
	}
	e.tr.UninstallFunc = func(context.Context, store.Connection) error { return errors.New("boom") }
	e.do("POST", "/connections/web-1/uninstall", nil, http.StatusInternalServerError, nil)
	e.tr.UninstallFunc = nil
	e.do("POST", "/connections/web-1/uninstall", nil, http.StatusNoContent, nil)
	e.do("POST", "/connections/nope/test", nil, http.StatusNotFound, nil)
}

type fakeRunner struct {
	got     wire.ToolRun
	readArg string
}

func (f *fakeRunner) ReadOutput(id, stream string, offset, length int) (json.RawMessage, bool) {
	f.readArg = fmt.Sprintf("%s %s %d %d", id, stream, offset, length)
	if id != "out_1" {
		return nil, false
	}
	return json.RawMessage(`{"id":"out_1","text":"hi","total_bytes":2,"untrusted_content":true}`), true
}

func (f *fakeRunner) ToolsFor(tok store.Token) ([]store.ToolInfo, error) {
	return []store.ToolInfo{{Name: "uptime", Reason: tok.ToolReason("uptime", nil), Targets: []string{"web-1"}}}, nil
}

func (f *fakeRunner) RunAsOwner(_ context.Context, who audit.Actor, tool, conn string, params map[string]json.RawMessage, dry bool) (bool, json.RawMessage, error) {
	f.got = wire.ToolRun{Connection: conn, Params: params, DryRun: dry}
	return tool == "fails", json.RawMessage(`{"stdout":"hi","untrusted_content":true}`), nil
}

func TestBulkAndToolRun(t *testing.T) {
	bundle.Params = bundle.KDF{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	e := setup(t)
	key, _ := sshkey.Generate("")
	var sum wire.ImportSummary
	e.do("POST", "/credentials/import", wire.CredentialImport{Items: []wire.CredentialCreate{
		{Name: "web-key", Kind: store.CredentialSSHKey, PrivateKey: string(key.Private)},
		{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "plaintext-marker-pw"},
	}}, http.StatusOK, &sum)
	if len(sum.Results) != 2 {
		t.Fatalf("%+v", sum)
	}
	// One record per credential, naming it.
	if r, _ := e.ring.Read(0, audit.Filter{Type: "credential_import"}, 0); len(r) != 2 || r[0].Str("subject") != "web-key" || r[1].Str("subject") != "db" {
		t.Fatalf("import records: %+v", r)
	}
	// All or nothing: one bad item stops the whole batch.
	e.do("POST", "/credentials/import", wire.CredentialImport{Items: []wire.CredentialCreate{
		{Name: "new-one", Kind: store.CredentialPassword, User: "u", Password: "p"},
		{Name: "bad", Kind: store.CredentialSSHKey, PrivateKey: "garbage"},
	}}, http.StatusBadRequest, nil)
	e.do("GET", "/credentials/new-one", nil, http.StatusNotFound, nil)

	e.do("POST", "/credentials/export", wire.CredentialExport{Passphrase: "short"}, http.StatusBadRequest, nil)
	var b json.RawMessage
	e.do("POST", "/credentials/export", wire.CredentialExport{Passphrase: "a long bundle passphrase"}, http.StatusOK, &b)
	if strings.Contains(string(b), "plaintext-marker-pw") || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("export bundle holds plaintext")
	}
	e.do("POST", "/credentials/import", wire.CredentialImport{Bundle: b, Passphrase: "wrong passphrase!!"}, http.StatusBadRequest, nil)
	e.do("POST", "/credentials/import", wire.CredentialImport{Bundle: b, Passphrase: "a long bundle passphrase"}, http.StatusConflict, nil)
	e.do("POST", "/credentials/import", wire.CredentialImport{Bundle: b, Passphrase: "a long bundle passphrase", Replace: true}, http.StatusOK, &sum)
	if len(sum.Results) != 2 || sum.Results[0].Action != store.ActionReplaced {
		t.Fatalf("%+v", sum)
	}
	var c store.Credential
	e.do("GET", "/credentials/web-key", nil, http.StatusOK, &c)
	if c.Fingerprint != key.Fingerprint {
		t.Fatal("round-tripped key differs")
	}

	// An item gives its host key, or the fingerprint to check the
	// server's against.
	var hk wire.HostKey
	e.do("POST", "/hostkeys", wire.HostKeyRequest{Host: "a.example.com"}, http.StatusOK, &hk)
	e.do("POST", "/connections/import", wire.ConnectionImport{Items: []wire.ConnectionFileItem{
		{Connection: store.Connection{Name: "a", Host: "a.example.com", User: "u", Credential: "db", HostKey: hk.HostKey}},
		{Connection: store.Connection{Name: "b", Host: "b.example.com", User: "u", Credential: "db"}, HostKeyFingerprint: hk.Fingerprint},
	}}, http.StatusOK, &sum)
	if len(sum.Results) != 2 {
		t.Fatalf("%+v", sum)
	}

	e.do("POST", "/tools/uptime/run", wire.ToolRun{Connection: "a"}, http.StatusBadRequest, nil) // no runner configured
	fr := &fakeRunner{}
	srv := httptest.NewServer((&Server{Owner: &owner.Service{Store: e.st, Vault: e.vs}, Tools: fr}).Handler())
	defer srv.Close()
	e.srv = srv
	var tr wire.ToolRunResult
	e.do("POST", "/tools/uptime/run", wire.ToolRun{Connection: "a", Params: map[string]json.RawMessage{"n": json.RawMessage("1")}, DryRun: true}, http.StatusOK, &tr)
	if tr.IsError || fr.got.Connection != "a" || !fr.got.DryRun || string(fr.got.Params["n"]) != "1" {
		t.Fatalf("%+v %+v", tr, fr.got)
	}
	e.do("POST", "/tools/uptime/run", wire.ToolRun{Connection: "ghost"}, http.StatusNotFound, nil)

	// The full output of an owner's run, a page at a time.
	var page map[string]any
	e.do("GET", "/outputs/out_1?stream=stderr&offset=5&length=10", nil, http.StatusOK, &page)
	if page["text"] != "hi" || fr.readArg != "out_1 stderr 5 10" {
		t.Fatalf("output page %v, asked %q", page, fr.readArg)
	}
	e.do("GET", "/outputs/out_2", nil, http.StatusNotFound, nil)
	e.do("GET", "/outputs/out_1?stream=both", nil, http.StatusBadRequest, nil)
	e.do("GET", "/outputs/out_1?offset=-1", nil, http.StatusBadRequest, nil)

	// A token's tools as the gateway resolves them.
	var tools []store.ToolInfo
	e.do("GET", "/tokens/agent/tools", nil, http.StatusOK, &tools)
	if len(tools) != 1 || tools[0].Reason != "all" || tools[0].Targets[0] != "web-1" {
		t.Fatalf("token tools %+v", tools)
	}
	e.do("GET", "/tokens/ghost/tools", nil, http.StatusNotFound, nil)
}

// Every change the owner makes over the API is audited under the token
// that made it, and one to a connection is found by the connection.
func TestOwnerChangesAudited(t *testing.T) {
	e := setup(t)
	e.do("POST", "/scripts", scriptJSON, http.StatusCreated, nil)
	e.do("POST", "/credentials", wire.CredentialCreate{Name: "web-key", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, nil)
	e.do("POST", "/connections", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "web-key"}, http.StatusCreated, nil)
	e.do("POST", "/tokens", store.Token{Name: "claude", Tools: store.Scope{All: true}}, http.StatusCreated, nil)
	e.do("PUT", "/settings", store.Settings{Theme: "airlock"}, http.StatusOK, nil)
	e.do("DELETE", "/scripts/uptime", nil, http.StatusNoContent, nil)

	recs, _ := e.ring.Read(0, audit.Filter{Actor: "owner"}, 0)
	got := map[string]audit.Record{}
	for _, r := range recs {
		got[r.Type] = r
	}
	for _, typ := range []string{"script_save", "credential_create", "connection_create", "token_create", "settings_save", "script_delete"} {
		r, ok := got[typ]
		if !ok {
			t.Errorf("no %s record in %+v", typ, recs)
			continue
		}
		if r.Str("via") != "api" || !r.OK() {
			t.Errorf("%s: %v", typ, r.Attrs)
		}
	}
	if recs, _ = e.ring.Read(0, audit.Filter{Connection: "web-1"}, 0); len(recs) != 1 || recs[0].Type != "connection_create" {
		t.Fatalf("by connection: %+v", recs)
	}
}

// Only agent tokens are made over the API: an owner token that expires,
// like a CLI session, must not mint itself one that never expires.
func TestTokensMadeAreAgentTokens(t *testing.T) {
	e := setup(t)
	_, session, err := e.st.CreateToken(store.Token{Name: "owner-1", Kind: store.TokenOwner, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	kinds := []string{store.TokenOwner, store.TokenCLI, "root"}
	for _, kind := range kinds {
		e.doAs(session, "POST", "/tokens", map[string]any{"name": "minted", "kind": kind}, http.StatusBadRequest, nil)
		e.do("POST", "/tokens", map[string]any{"name": "minted", "kind": kind}, http.StatusBadRequest, nil)
	}
	if _, err := e.st.GetToken("minted"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a token was made: %v", err)
	}
	if recs, _ := e.ring.Read(0, audit.Filter{Actor: "owner-1", Type: "token_create"}, 0); len(recs) != len(kinds) || recs[0].OK() {
		t.Fatalf("refusals not audited: %+v", recs)
	}
	var tc wire.TokenCreated
	e.doAs(session, "POST", "/tokens", map[string]any{"name": "minted"}, http.StatusCreated, &tc)
	if tc.Token.Kind != store.TokenAgent {
		t.Fatalf("made %+v", tc.Token)
	}
}

func TestAudit(t *testing.T) {
	e := setup(t)
	var page wire.AuditPage
	e.do("GET", "/audit", nil, http.StatusOK, &page)
	if len(page.Records) != 0 || page.Next != 0 {
		t.Fatalf("empty ring %+v", page)
	}
	e.audit.Info("tool_call", "tool", "tail_log", "target", "web-1", "ok", true)
	e.audit.Info("tool_call", "tool", "restart_app", "target", "web-2", "ok", false)
	e.do("GET", "/audit?connection=web-2", nil, http.StatusOK, &page)
	if len(page.Records) != 1 || page.Records[0].Str("tool") != "restart_app" || page.Next != 2 {
		t.Fatalf("filtered %+v", page)
	}

	// Long-poll: returns when a matching record arrives.
	done := make(chan wire.AuditPage, 1)
	go func() {
		var p wire.AuditPage
		e.do("GET", "/audit?after=2&tool=tail_log&wait=10s", nil, http.StatusOK, &p)
		done <- p
	}()
	time.Sleep(50 * time.Millisecond)
	e.audit.Info("tool_call", "tool", "tail_log", "target", "web-2")
	select {
	case p := <-done:
		if len(p.Records) != 1 || p.Records[0].Seq != 3 || p.Next != 3 {
			t.Fatalf("long-poll %+v", p)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long-poll did not return")
	}
	// And returns empty when the wait passes.
	e.do("GET", "/audit?after=3&wait=50ms", nil, http.StatusOK, &page)
	if len(page.Records) != 0 || page.Next != 3 {
		t.Fatalf("timed out poll %+v", page)
	}

	for _, q := range []string{"after=x", "limit=0", "limit=5000", "wait=2m", "wait=soon"} {
		e.do("GET", "/audit?"+q, nil, http.StatusBadRequest, nil)
	}
	e.doAs(e.agent, "GET", "/audit", nil, http.StatusUnauthorized, nil)
}
