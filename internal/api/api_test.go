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
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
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
	_, owner, err := st.CreateToken(store.Token{Name: "owner", Kind: store.TokenOwner})
	if err != nil {
		t.Fatal(err)
	}
	_, agent, err := st.CreateToken(store.Token{Name: "agent", Kind: store.TokenAgent, AllTools: true})
	if err != nil {
		t.Fatal(err)
	}
	hostKey, _ := sshkey.Generate("")
	pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hostKey.Public))
	tr := &fake.Transport{}
	ring := audit.NewRing(100)
	srv := httptest.NewServer((&Server{Store: st, Vault: vs, Transport: tr, Audit: ring,
		FetchHostKey: func(_ context.Context, host string, _ int) (ssh.PublicKey, error) {
			if host == "down.example.com" {
				return nil, fmt.Errorf("%w: refused", transport.ErrUnreachable)
			}
			return pub, nil
		}}).Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, tr: tr, srv: srv, st: st, vs: vs, secret: key, owner: owner, agent: agent,
		audit: slog.New(ring.Handler(slog.NewJSONHandler(io.Discard, nil)))}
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
	req, _ := http.NewRequest(method, e.srv.URL+Prefix+path, rd)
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
	var v ScriptView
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

	var hist []ScriptVersion
	e.do("GET", "/scripts/uptime/history", nil, http.StatusOK, &hist)
	if len(hist) != 2 || hist[0].Body != "" {
		t.Fatalf("history: %+v", hist)
	}
	e.do("GET", "/scripts/uptime?version=1", nil, http.StatusOK, &v)
	if v.Version.Body != "uptime\n" || v.Current != 2 {
		t.Fatalf("version 1: %+v", v)
	}
	e.do("POST", "/scripts/uptime/rollback", RollbackRequest{Version: 1}, http.StatusOK, &v)
	if v.Current != 1 {
		t.Fatalf("rollback: %+v", v)
	}
	var list []ScriptSummary
	e.do("GET", "/scripts", nil, http.StatusOK, &list)
	if len(list) != 1 || list[0].Type != "shell" {
		t.Fatalf("list: %+v", list)
	}

	// Validation errors carry the problems.
	var er map[string]Error
	bad := strings.Replace(scriptJSON, `"type": "shell"`, `"type": "cobol"`, 1)
	e.do("POST", "/scripts/validate", bad, http.StatusBadRequest, &er)
	if er["error"].Code != CodeInvalid || len(er["error"].Problems) == 0 {
		t.Fatalf("validate: %+v", er)
	}
	e.do("POST", "/scripts/validate", scriptJSON, http.StatusOK, nil)
	reserved := strings.Replace(scriptJSON, `"name": "uptime"`, `"name": "read_file"`, 1)
	e.do("POST", "/scripts", reserved, http.StatusBadRequest, nil)

	// Unknown fields and trailing data are refused.
	e.do("POST", "/scripts", `{"definition": {}, "body": "", "extra": 1}`, http.StatusBadRequest, nil)
	e.do("POST", "/scripts", scriptJSON+"{}", http.StatusBadRequest, nil)

	var types []ScriptType
	e.do("GET", "/script-types", nil, http.StatusOK, &types)
	if types[len(types)-1].Type != "custom" {
		t.Fatalf("types: %+v", types)
	}
}

func TestResourcesFlow(t *testing.T) {
	e := setup(t)
	e.do("POST", "/scripts", scriptJSON, http.StatusCreated, nil)
	e.do("POST", "/groups", store.Group{Name: "base", Scripts: []string{"uptime"}, Builtins: []string{"read_file"}}, http.StatusCreated, nil)

	var cred store.Credential
	e.do("POST", "/credentials", CredentialCreate{Name: "web-key", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, &cred)
	if !strings.HasPrefix(cred.PublicKey, "ssh-ed25519 ") || cred.Sealed != nil {
		t.Fatalf("credential: %+v", cred)
	}
	e.do("POST", "/credentials", CredentialCreate{Name: "web-key", Kind: store.CredentialSSHKey, Generate: true}, http.StatusConflict, nil)
	e.do("POST", "/credentials", CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "plaintext-marker-pw"}, http.StatusCreated, nil)
	e.do("POST", "/credentials", CredentialCreate{Name: "x", Kind: store.CredentialSSHKey, PrivateKey: "garbage"}, http.StatusBadRequest, nil)

	conn := store.Connection{Name: "web-1", Host: "web-1.example.com", User: "deploy", Credential: "web-key",
		Groups: []string{"base"}, Labels: map[string]string{"env": "prod"}}
	e.do("POST", "/connections", conn, http.StatusCreated, nil)
	conn.Port = 2222
	conn.Labels = map[string]string{"env": "staging"}
	var got store.Connection
	e.do("PUT", "/connections/web-1", conn, http.StatusOK, &got)
	if got.Port != 2222 || got.RunnerMode != store.RunnerKept {
		t.Fatalf("connection: %+v", got)
	}
	var cs []store.Connection
	e.do("GET", "/connections?label=env=prod", nil, http.StatusOK, &cs)
	if len(cs) != 0 {
		t.Fatalf("label filter: %+v", cs)
	}
	e.do("GET", "/connections?label=env=staging", nil, http.StatusOK, &cs)
	if len(cs) != 1 {
		t.Fatalf("label filter: %+v", cs)
	}

	var tc TokenCreated
	e.do("POST", "/tokens", store.Token{Name: "claude", Labels: map[string]string{"env": "staging"}, Tools: []string{"uptime"}}, http.StatusCreated, &tc)
	if !strings.HasPrefix(tc.Secret, store.AgentPrefix) || tc.Token.Hash != "" || tc.Token.Kind != store.TokenAgent {
		t.Fatalf("token: %+v", tc)
	}
	var toks []store.Token
	e.do("GET", "/tokens", nil, http.StatusOK, &toks)
	for _, tk := range toks {
		if tk.Hash != "" {
			t.Fatal("token hash exposed")
		}
	}
	var tk store.Token
	e.do("PUT", "/tokens/claude", store.Token{AllTools: true}, http.StatusOK, &tk)
	if !tk.AllTools || len(tk.Labels) != 0 {
		t.Fatalf("token update: %+v", tk)
	}
	// The agent token still cannot reach the API.
	e.doAs(tc.Secret, "GET", "/tokens", nil, http.StatusUnauthorized, nil)

	e.do("DELETE", "/groups/base", nil, http.StatusConflict, nil)
	e.do("DELETE", "/credentials/web-key", nil, http.StatusConflict, nil)
	e.do("DELETE", "/connections/web-1", nil, http.StatusNoContent, nil)
	e.do("DELETE", "/groups/base", nil, http.StatusNoContent, nil)
	e.do("DELETE", "/tokens/claude", nil, http.StatusNoContent, nil)
	e.do("GET", "/tokens/claude", nil, http.StatusNotFound, nil)

	var st Status
	e.do("GET", "/status", nil, http.StatusOK, &st)
	if st.Scripts != 1 || st.Credentials != 2 || st.Connections != 0 || st.Vault.Sealed {
		t.Fatalf("status: %+v", st)
	}
}

func TestVaultSealedAndUnlock(t *testing.T) {
	e := setup(t)
	e.vs.Set(nil)
	var er map[string]Error
	e.do("POST", "/credentials", CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "u", Password: "p"}, http.StatusServiceUnavailable, &er)
	if er["error"].Code != CodeSealed {
		t.Fatalf("%+v", er)
	}
	e.do("POST", "/vault/unlock", UnlockRequest{Secret: vault.GenerateKey()}, http.StatusForbidden, nil)
	var vs VaultStatus
	e.do("POST", "/vault/unlock", UnlockRequest{Secret: e.secret}, http.StatusOK, &vs)
	if vs.Sealed || !vs.Initialized {
		t.Fatalf("%+v", vs)
	}
	e.do("POST", "/credentials", CredentialCreate{Name: "db", Kind: store.CredentialPassword, User: "u", Password: "p"}, http.StatusCreated, nil)
}

func TestRemoteEndpoints(t *testing.T) {
	e := setup(t)
	var hk HostKey
	e.do("POST", "/hostkeys", HostKeyRequest{Host: "web-1.example.com"}, http.StatusOK, &hk)
	if !strings.HasPrefix(hk.HostKey, "ssh-ed25519 ") || !strings.HasPrefix(hk.Fingerprint, "SHA256:") {
		t.Fatalf("%+v", hk)
	}
	var er map[string]Error
	e.do("POST", "/hostkeys", HostKeyRequest{Host: "down.example.com"}, http.StatusBadGateway, &er)
	if er["error"].Code != CodeUnreachable {
		t.Fatalf("%+v", er)
	}

	e.do("POST", "/credentials", CredentialCreate{Name: "k", Kind: store.CredentialSSHKey, Generate: true}, http.StatusCreated, nil)
	e.do("POST", "/connections", store.Connection{Name: "web-1", Host: "web-1.example.com", User: "u", Credential: "k", HostKey: hk.HostKey}, http.StatusCreated, nil)
	var rep transport.Report
	e.do("POST", "/connections/web-1/test", nil, http.StatusOK, &rep)
	if rep.Connection != "web-1" {
		t.Fatalf("%+v", rep)
	}
	e.tr.TestFunc = func(context.Context, store.Connection) (transport.Report, error) {
		return transport.Report{}, fmt.Errorf("%w: denied", transport.ErrAuth)
	}
	e.do("POST", "/connections/web-1/test", nil, http.StatusBadGateway, &er)
	if er["error"].Code != CodeAuthFailed {
		t.Fatalf("%+v", er)
	}
	e.tr.UninstallFunc = func(context.Context, store.Connection) error { return errors.New("boom") }
	e.do("POST", "/connections/web-1/uninstall", nil, http.StatusInternalServerError, nil)
	e.tr.UninstallFunc = nil
	e.do("POST", "/connections/web-1/uninstall", nil, http.StatusNoContent, nil)
	e.do("POST", "/connections/nope/test", nil, http.StatusNotFound, nil)
}

type fakeRunner struct{ got ToolRun }

func (f *fakeRunner) RunAsOwner(_ context.Context, tool, conn string, params map[string]json.RawMessage, dry bool) (bool, json.RawMessage, error) {
	f.got = ToolRun{Connection: conn, Params: params, DryRun: dry}
	return tool == "fails", json.RawMessage(`{"stdout":"hi","untrusted_content":true}`), nil
}

func TestBulkAndToolRun(t *testing.T) {
	bundle.Params = bundle.KDF{Time: 1, MemoryKiB: 8 * 1024, Threads: 1}
	e := setup(t)
	key, _ := sshkey.Generate("")
	var sum ImportSummary
	e.do("POST", "/credentials/import", CredentialImport{Items: []CredentialCreate{
		{Name: "web-key", Kind: store.CredentialSSHKey, PrivateKey: string(key.Private)},
		{Name: "db", Kind: store.CredentialPassword, User: "app", Password: "plaintext-marker-pw"},
	}}, http.StatusOK, &sum)
	if len(sum.Results) != 2 {
		t.Fatalf("%+v", sum)
	}
	// All or nothing: one bad item stops the whole batch.
	e.do("POST", "/credentials/import", CredentialImport{Items: []CredentialCreate{
		{Name: "new-one", Kind: store.CredentialPassword, User: "u", Password: "p"},
		{Name: "bad", Kind: store.CredentialSSHKey, PrivateKey: "garbage"},
	}}, http.StatusBadRequest, nil)
	e.do("GET", "/credentials/new-one", nil, http.StatusNotFound, nil)

	e.do("POST", "/credentials/export", CredentialExport{Passphrase: "short"}, http.StatusBadRequest, nil)
	var b json.RawMessage
	e.do("POST", "/credentials/export", CredentialExport{Passphrase: "a long bundle passphrase"}, http.StatusOK, &b)
	if strings.Contains(string(b), "plaintext-marker-pw") || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("export bundle holds plaintext")
	}
	e.do("POST", "/credentials/import", CredentialImport{Bundle: b, Passphrase: "wrong passphrase!!"}, http.StatusBadRequest, nil)
	e.do("POST", "/credentials/import", CredentialImport{Bundle: b, Passphrase: "a long bundle passphrase"}, http.StatusConflict, nil)
	e.do("POST", "/credentials/import", CredentialImport{Bundle: b, Passphrase: "a long bundle passphrase", Replace: true}, http.StatusOK, &sum)
	if len(sum.Results) != 2 || sum.Results[0].Action != store.ActionReplaced {
		t.Fatalf("%+v", sum)
	}
	var c store.Credential
	e.do("GET", "/credentials/web-key", nil, http.StatusOK, &c)
	if c.Fingerprint != key.Fingerprint {
		t.Fatal("round-tripped key differs")
	}

	e.do("POST", "/connections/import", ConnectionImport{Items: []store.Connection{
		{Name: "a", Host: "a.example.com", User: "u", Credential: "db"},
		{Name: "b", Host: "b.example.com", User: "u", Credential: "db"},
	}}, http.StatusOK, &sum)
	if len(sum.Results) != 2 {
		t.Fatalf("%+v", sum)
	}

	e.do("POST", "/tools/uptime/run", ToolRun{Connection: "a"}, http.StatusBadRequest, nil) // no runner configured
	fr := &fakeRunner{}
	srv := httptest.NewServer((&Server{Store: e.st, Vault: e.vs, Tools: fr}).Handler())
	defer srv.Close()
	e.srv = srv
	var tr ToolRunResult
	e.do("POST", "/tools/uptime/run", ToolRun{Connection: "a", Params: map[string]json.RawMessage{"n": json.RawMessage("1")}, DryRun: true}, http.StatusOK, &tr)
	if tr.IsError || fr.got.Connection != "a" || !fr.got.DryRun || string(fr.got.Params["n"]) != "1" {
		t.Fatalf("%+v %+v", tr, fr.got)
	}
	e.do("POST", "/tools/uptime/run", ToolRun{Connection: "ghost"}, http.StatusNotFound, nil)
}

func TestAudit(t *testing.T) {
	e := setup(t)
	var page AuditPage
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
	done := make(chan AuditPage, 1)
	go func() {
		var p AuditPage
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
