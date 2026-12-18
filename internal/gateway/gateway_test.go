package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

type env struct {
	t   *testing.T
	st  *store.Store
	tr  *fake.Transport
	gw  *Gateway
	srv *httptest.Server
}

func mustDef(t *testing.T, js string) spec.Definition {
	t.Helper()
	var d spec.Definition
	if err := json.Unmarshal([]byte(js), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

const tailDef = `{"name": "tail_log", "type": "shell", "description": "Last lines of a log.",
 "params": {"type": "object", "additionalProperties": false, "required": ["log"], "properties": {
   "log": {"type": "string", "enum": ["app", "errors"], "description": "Which log."},
   "lines": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10}}},
 "args": ["{log}", "{lines}"], "output": {"format": "lines", "description": "Log lines."},
 "fanout": true, "dry_run": {"args": ["--dry-run"]},
 "examples": [{"description": "Errors", "params": {"log": "errors"}, "output": "boom"}]}`

const restartDef = `{"name": "restart_app", "type": "bash", "description": "Restart the app.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}, "writes": true}`

const statusDef = `{"name": "app_status", "type": "python", "description": "App status as JSON.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}},
 "output": {"format": "json", "schema": {"type": "object", "properties": {"up": {"type": "boolean"}}}}}`

func setup(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, k, _ := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	key, _ := sshkey.Generate("")
	must(t, func() error {
		_, err := st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false)
		return err
	})
	for _, d := range []string{tailDef, restartDef, statusDef} {
		def := mustDef(t, d)
		must(t, func() error { _, err := st.SaveScript(def, []byte("echo hi\n"), "", store.SaveCreate); return err })
	}
	must(t, func() error {
		_, err := st.CreateGroup(store.Group{Name: "base", Scripts: []string{"tail_log", "app_status"}, Builtins: []string{"read_file"}})
		return err
	})
	must(t, func() error {
		_, err := st.CreateGroup(store.Group{Name: "ops", Scripts: []string{"restart_app"}})
		return err
	})
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "web-1.internal.example.com", User: "deploy", Labels: map[string]string{"env": "prod", "role": "web"},
			Groups: []string{"base", "ops"}, Roots: map[string]string{"logs": "/var/log/app"},
			Interpreters: map[string]string{"python": "/opt/py/bin/python3"}, Vars: map[string]string{"APP": "shop"},
			Rewrite: []store.Rewrite{{From: "web-1.internal.example.com", To: "web-1"}}},
		{Name: "web-2", Host: "10.0.0.12", User: "deploy", Labels: map[string]string{"env": "prod", "role": "web"}, Groups: []string{"base"}},
		{Name: "db-1", Host: "db-1.internal.example.com", User: "postgres", Labels: map[string]string{"env": "prod", "role": "db"}, Groups: []string{"base"}},
		{Name: "stage-1", Host: "stage.internal.example.com", User: "deploy", Labels: map[string]string{"env": "staging"}, Groups: []string{"base", "ops"}},
	} {
		c.Credential = "key"
		must(t, func() error { _, err := st.CreateConnection(c); return err })
	}
	tr := &fake.Transport{}
	gw := New(Config{Store: st, Transport: tr})
	t.Cleanup(gw.Close)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, st: st, tr: tr, gw: gw, srv: srv}
}

func must(t *testing.T, f func() error) {
	t.Helper()
	if err := f(); err != nil {
		t.Fatal(err)
	}
}

func (e *env) token(tk store.Token) string {
	e.t.Helper()
	tk.Kind = store.TokenAgent
	_, secret, err := e.st.CreateToken(tk)
	if err != nil {
		e.t.Fatal(err)
	}
	return secret
}

type bearer struct {
	token string
	sid   *atomic.Value
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err == nil && b.sid != nil {
		if s := resp.Header.Get("Mcp-Session-Id"); s != "" {
			b.sid.Store(s)
		}
	}
	return resp, err
}

func (e *env) connect(secret string, onChange func()) *mcp.ClientSession {
	e.t.Helper()
	opts := &mcp.ClientOptions{}
	if onChange != nil {
		opts.ToolListChangedHandler = func(context.Context, *mcp.ToolListChangedRequest) { onChange() }
	}
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, opts)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: e.srv.URL, HTTPClient: &http.Client{Transport: bearer{token: secret}}, MaxRetries: -1,
	}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { cs.Close() })
	return cs
}

func toolNames(t *testing.T, cs *mcp.ClientSession) []string {
	t.Helper()
	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	return names
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args any) (*mcp.CallToolResult, map[string]any) {
	t.Helper()
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	var body map[string]any
	if err := json.Unmarshal([]byte(text), &body); err != nil {
		t.Fatalf("result is not JSON: %s", text)
	}
	return res, body
}

func errCode(body map[string]any) string {
	if e, ok := body["error"].(map[string]any); ok {
		return e["code"].(string)
	}
	return ""
}

func TestToolListFollowsScope(t *testing.T) {
	e := setup(t)
	web := e.connect(e.token(store.Token{Name: "web", Labels: map[string]string{"role": "web"}, AllTools: true}), nil)
	if got := toolNames(t, web); !slices.Equal(got, []string{"app_status", "list_targets", "read_file", "restart_app", "tail_log"}) {
		t.Fatalf("web tools %v", got)
	}
	narrow := e.connect(e.token(store.Token{Name: "narrow", Connections: []string{"db-1"}, Tools: []string{"tail_log"}}), nil)
	if got := toolNames(t, narrow); !slices.Equal(got, []string{"list_targets", "tail_log"}) {
		t.Fatalf("narrow tools %v", got)
	}

	res, _ := web.ListTools(context.Background(), nil)
	for _, tl := range res.Tools {
		switch tl.Name {
		case "tail_log":
			schema := tl.InputSchema.(map[string]any)
			props := schema["properties"].(map[string]any)
			for _, p := range []string{"log", "lines", "target", "targets", "labels", "dry_run"} {
				if props[p] == nil {
					t.Errorf("tail_log schema lacks %s", p)
				}
			}
			enum := props["target"].(map[string]any)["enum"].([]any)
			if len(enum) != 2 {
				t.Errorf("tail_log targets %v", enum)
			}
			if !tl.Annotations.ReadOnlyHint || *tl.Annotations.DestructiveHint {
				t.Error("tail_log annotations")
			}
			if !strings.Contains(tl.Description, "Example: Errors") || !strings.Contains(tl.Description, "Output (lines): Log lines.") {
				t.Errorf("description %q", tl.Description)
			}
		case "restart_app":
			schema := tl.InputSchema.(map[string]any)
			if !slices.Contains(schema["required"].([]any), any("target")) {
				t.Error("non-fanout tool must require target")
			}
			if tl.Annotations.ReadOnlyHint || !*tl.Annotations.DestructiveHint {
				t.Error("restart_app annotations")
			}
		case "app_status":
			if tl.OutputSchema == nil {
				t.Error("app_status lacks outputSchema")
			}
		}
	}

	_, body := call(t, web, "list_targets", map[string]any{})
	ts := body["targets"].([]any)
	if len(ts) != 2 {
		t.Fatalf("targets %v", ts)
	}
	raw, _ := json.Marshal(body)
	for _, leak := range []string{"internal.example.com", "10.0.0.12", "deploy", "postgres", "22", "kept"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("list_targets leaks %q: %s", leak, raw)
		}
	}
}

func TestCallSingleTarget(t *testing.T) {
	e := setup(t)
	e.tr.RunFunc = func(_ context.Context, _ store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, RequestID: req.RequestID,
			Stdout: "error at web-1.internal.example.com key AKIAABCDEFGHIJKLMNOP\n"}, nil
	}
	cs := e.connect(e.token(store.Token{Name: "a", Labels: map[string]string{"env": "prod"}, AllTools: true}), nil)
	res, body := call(t, cs, "tail_log", map[string]any{"target": "web-1", "log": "errors"})
	if res.IsError || body["untrusted_content"] != true {
		t.Fatalf("result %v", body)
	}
	if out := body["stdout"].(string); out != "error at web-1 key [redacted aws key id]\n" {
		t.Fatalf("stdout %q", out)
	}
	calls := e.tr.Calls()
	if len(calls) != 1 {
		t.Fatalf("calls %d", len(calls))
	}
	req := calls[0].Request
	if req.Op != protocol.OpRun || string(req.Script) != "echo hi\n" || req.Vars["APP"] != "shop" || req.Tool.Name != "tail_log" {
		t.Fatalf("request %+v", req)
	}
	if string(req.Params["log"]) != `"errors"` || req.Params["target"] != nil {
		t.Fatalf("params %v", req.Params)
	}

	// Connection interpreter override.
	e.tr.RunFunc = func(_ context.Context, _ store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, Stdout: `{"up": true}`}, nil
	}
	res, _ = call(t, cs, "app_status", map[string]any{"target": "web-1"})
	if got := e.tr.Calls()[1].Request.Interpreter; got[0] != "/opt/py/bin/python3" {
		t.Fatalf("interpreter %v", got)
	}
	if sc, ok := res.StructuredContent.(map[string]any); !ok || sc["up"] != true {
		t.Fatalf("structured %v", res.StructuredContent)
	}
	e.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, Stdout: "not json"}, nil
	}
	res, body = call(t, cs, "app_status", map[string]any{"target": "web-1"})
	if !res.IsError || errCode(body) != CodeOutputMismatch {
		t.Fatalf("mismatch %v", body)
	}

	// Built-in.
	e.tr.RunFunc = nil
	call(t, cs, "read_file", map[string]any{"target": "web-1", "root": "logs", "path": "app.log"})
	if got := e.tr.Calls()[3].Request; got.Op != protocol.OpBuiltin || got.Roots["logs"] != "/var/log/app" {
		t.Fatalf("builtin request %+v", got)
	}
}

func TestCallRefusals(t *testing.T) {
	e := setup(t)
	cs := e.connect(e.token(store.Token{Name: "a", Labels: map[string]string{"role": "web"}, Tools: []string{"tail_log", "restart_app"}}), nil)
	cases := []struct {
		tool string
		args map[string]any
		code string
	}{
		{"tail_log", map[string]any{"log": "app"}, CodeInvalidParams},                                   // no target
		{"tail_log", map[string]any{"target": "db-1", "log": "app"}, CodeUnknownTarget},                 // outside scope
		{"tail_log", map[string]any{"target": "web-1", "log": "secrets"}, CodeInvalidParams},            // enum
		{"tail_log", map[string]any{"target": "web-1", "log": "app", "lines": 1000}, CodeInvalidParams}, // max
		{"tail_log", map[string]any{"target": "web-1", "log": "app", "extra": 1}, CodeInvalidParams},    // unknown param
		{"tail_log", map[string]any{"target": "web-1", "targets": []string{"web-2"}, "log": "app"}, CodeInvalidParams},
		{"tail_log", map[string]any{"labels": map[string]string{"role": "db"}, "log": "app"}, CodeUnknownTarget},
		{"restart_app", map[string]any{"targets": []string{"web-1"}}, CodeInvalidParams},       // not fanout
		{"restart_app", map[string]any{"target": "web-1", "dry_run": true}, CodeInvalidParams}, // no dry run
	}
	for _, c := range cases {
		res, body := call(t, cs, c.tool, c.args)
		if !res.IsError || errCode(body) != c.code {
			t.Errorf("%s %v: got %v", c.tool, c.args, body)
		}
	}
	// A tool outside the token is not registered at all.
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "read_file", Arguments: map[string]any{"target": "web-1"}}); err == nil {
		t.Error("tool outside the token was callable")
	}
	if n := len(e.tr.Calls()); n != 0 {
		t.Fatalf("refused calls reached the transport %d times", n)
	}
}

func TestFanout(t *testing.T) {
	e := setup(t)
	e.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		if conn.Name == "web-2" {
			return protocol.Response{}, fmt.Errorf("%w: dial tcp 10.0.0.12:22: refused", transport.ErrUnreachable)
		}
		return protocol.Response{V: 1, OK: true, Stdout: "ok " + conn.Name}, nil
	}
	cs := e.connect(e.token(store.Token{Name: "a", Labels: map[string]string{"env": "prod"}, AllTools: true}), nil)
	res, body := call(t, cs, "tail_log", map[string]any{"labels": map[string]string{"role": "web"}, "log": "app", "dry_run": true})
	if res.IsError {
		t.Fatalf("partial failure marked as error: %v", body)
	}
	results := body["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("results %v", results)
	}
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "10.0.0.12") || strings.Contains(string(raw), "refused") {
		t.Fatalf("transport detail leaked: %s", raw)
	}
	for _, r := range results {
		m := r.(map[string]any)
		if m["target"] == "web-2" && errCode(m) != CodeTargetUnavailable {
			t.Errorf("web-2 %v", m)
		}
		if m["dry_run"] != true {
			t.Errorf("dry run not reported: %v", m)
		}
	}
	for _, c := range e.tr.Calls() {
		if !c.Request.DryRun {
			t.Error("dry run not sent")
		}
	}
}

func TestLiveUpdates(t *testing.T) {
	e := setup(t)
	changed := make(chan struct{}, 10)
	cs := e.connect(e.token(store.Token{Name: "a", Connections: []string{"stage-1"}, AllTools: true}), func() { changed <- struct{}{} })
	before := toolNames(t, cs)
	if slices.Contains(before, "new_tool") {
		t.Fatal("tool present too early")
	}
	def := mustDef(t, `{"name": "new_tool", "type": "shell", "description": "New.", "params": {"type": "object", "additionalProperties": false, "properties": {}}}`)
	must(t, func() error { _, err := e.st.SaveScript(def, []byte("true"), "", store.SaveCreate); return err })
	must(t, func() error {
		_, err := e.st.UpdateGroup("ops", func(g *store.Group) error { g.Scripts = append(g.Scripts, "new_tool"); return nil })
		return err
	})
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no tools/list_changed")
	}
	if got := toolNames(t, cs); !slices.Contains(got, "new_tool") {
		t.Fatalf("after save %v", got)
	}
	// Removing the group hides the tools.
	must(t, func() error {
		_, err := e.st.UpdateConnection("stage-1", func(c *store.Connection) error { c.Groups = []string{"base"}; return nil })
		return err
	})
	deadline := time.Now().Add(5 * time.Second)
	for slices.Contains(toolNames(t, cs), "new_tool") {
		if time.Now().After(deadline) {
			t.Fatal("tool still listed after group removal")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestTokenChecks(t *testing.T) {
	e := setup(t)
	secret := e.token(store.Token{Name: "a", AllTools: true, Connections: []string{"web-1"}})

	// Owner tokens and junk are refused on /mcp.
	_, owner, _ := e.st.CreateToken(store.Token{Name: "owner", Kind: store.TokenOwner})
	for _, s := range []string{owner, "alk_junk", ""} {
		c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil)
		_, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.srv.URL,
			HTTPClient: &http.Client{Transport: bearer{token: s}}, MaxRetries: -1}, nil)
		if err == nil {
			t.Errorf("token %q accepted", s)
		}
	}

	// A session cannot be continued with another token.
	sid := &atomic.Value{}
	c := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: e.srv.URL,
		HTTPClient: &http.Client{Transport: bearer{token: secret, sid: sid}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	other := e.token(store.Token{Name: "b", AllTools: true, Connections: []string{"db-1"}})
	req, _ := http.NewRequest("POST", e.srv.URL, strings.NewReader(`{"jsonrpc":"2.0","id":9,"method":"tools/list"}`))
	req.Header.Set("Authorization", "Bearer "+other)
	req.Header.Set("Mcp-Session-Id", sid.Load().(string))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-token session use: status %d", resp.StatusCode)
	}

	// Scope changes apply to the next call without reconnecting.
	must(t, func() error {
		_, err := e.st.UpdateToken("a", func(tk *store.Token) error { tk.Tools = []string{"tail_log"}; tk.AllTools = false; return nil })
		return err
	})
	res, body := call(t, cs, "restart_app", map[string]any{"target": "web-1"})
	if !res.IsError || errCode(body) != CodeInvalidParams {
		t.Fatalf("narrowed token still ran restart_app: %v", body)
	}

	// Revocation ends the session.
	must(t, func() error { return e.st.RevokeToken("a") })
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets"}); err == nil {
		t.Fatal("revoked token still works")
	}
}

func TestRateLimit(t *testing.T) {
	e := setup(t)
	cs := e.connect(e.token(store.Token{Name: "a", AllTools: true, Connections: []string{"web-1"}, RatePerMinute: 2}), nil)
	for i := range 3 {
		res, body := call(t, cs, "restart_app", map[string]any{"target": "web-1"})
		if i < 2 && res.IsError {
			t.Fatalf("call %d refused: %v", i, body)
		}
		if i == 2 && errCode(body) != CodeRateLimited {
			t.Fatalf("call %d not limited: %v", i, body)
		}
	}
}

func TestTransportErrorsAreNeutral(t *testing.T) {
	e := setup(t)
	cs := e.connect(e.token(store.Token{Name: "a", AllTools: true, Connections: []string{"web-1"}}), nil)
	for _, err := range []error{
		fmt.Errorf("%w: ssh: unable to authenticate as deploy@web-1.internal.example.com", transport.ErrAuth),
		fmt.Errorf("%w: web-1 presented a different host key", transport.ErrHostKey),
		fmt.Errorf("%w: exit 126: /home/deploy/.airlock/airlock-runner: Permission denied", transport.ErrRunner),
		vault.ErrSealed,
		errors.New("boom"),
	} {
		e.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
			return protocol.Response{}, err
		}
		_, body := call(t, cs, "restart_app", map[string]any{"target": "web-1"})
		raw, _ := json.Marshal(body)
		for _, leak := range []string{"deploy", "internal.example.com", "host key", ".airlock", "ssh", "vault", "boom"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("error leaks %q: %s", leak, raw)
			}
		}
	}
}

func TestRunAsOwner(t *testing.T) {
	e := setup(t)
	isErr, res, err := e.gw.RunAsOwner(context.Background(), "tail_log", "db-1", map[string]json.RawMessage{"log": json.RawMessage(`"app"`)}, true)
	if err != nil || isErr {
		t.Fatalf("%v %v %s", isErr, err, res)
	}
	if c := e.tr.Calls(); len(c) != 1 || c[0].Connection != "db-1" || !c[0].Request.DryRun {
		t.Fatalf("%+v", c)
	}
	if _, _, err := e.gw.RunAsOwner(context.Background(), "tail_log", "db-1", map[string]json.RawMessage{"target": json.RawMessage(`"web-1"`)}, false); err == nil {
		t.Fatal("reserved parameter accepted")
	}
	isErr, res, _ = e.gw.RunAsOwner(context.Background(), "restart_app", "db-1", nil, false)
	if !isErr || !strings.Contains(string(res), CodeInvalidParams) {
		t.Fatalf("tool not on connection: %v %s", isErr, res)
	}
}
