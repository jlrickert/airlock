package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"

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
	// ring keeps the audit records the gateway wrote.
	ring *audit.Ring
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
 "fanout": true, "dry_run": {"args": ["--dry-run"]}, "tags": ["logs"],
 "examples": [{"description": "Errors", "params": {"log": "errors"}, "output": "boom"}]}`

const restartDef = `{"name": "restart_app", "type": "bash", "description": "Restart the app.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}, "writes": true, "tags": ["ops"]}`

const statusDef = `{"name": "app_status", "type": "python", "description": "App status as JSON.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}},
 "output": {"format": "json", "schema": {"type": "object", "properties": {"up": {"type": "boolean"}}}}, "tags": ["app"]}`

func setup(t *testing.T) *env {
	t.Helper()
	return setupWith(t, nil)
}

// setupWith is setup with a hook to change the gateway's config.
func setupWith(t *testing.T, hook func(*store.Store, *Config)) *env {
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
		must(t, func() error {
			_, err := st.SaveScript(def, []byte("echo hi\n"), store.ScriptEdit{Mode: store.SaveCreate})
			return err
		})
	}
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "web-1.internal.example.com", User: "deploy", Tags: []string{"prod", "web"},
			Roots:        map[string]string{"logs": "/var/log/app"},
			Interpreters: map[string]string{"python": "/opt/py/bin/python3"}, Vars: map[string]string{"APP": "shop"},
			Rewrite: []store.Rewrite{{From: "web-1.internal.example.com", To: "web-1"}}},
		{Name: "web-2", Host: "10.0.0.12", User: "deploy", Tags: []string{"prod", "web"}},
		{Name: "db-1", Host: "db-1.internal.example.com", User: "postgres", Tags: []string{"db", "prod"}},
		{Name: "stage-1", Host: "stage.internal.example.com", User: "deploy", Tags: []string{"staging"}},
	} {
		c.Credential = "key"
		must(t, func() error { _, err := st.CreateConnection(c); return err })
	}
	tr := &fake.Transport{}
	ring := audit.NewRing(100)
	cfg := Config{Store: st, Transport: tr, Audit: audit.NewLog(ring.Handler(slog.DiscardHandler))}
	if hook != nil {
		hook(st, &cfg)
	}
	gw := New(cfg)
	t.Cleanup(gw.Close)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)
	return &env{t: t, st: st, tr: tr, gw: gw, srv: srv, ring: ring}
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

func TestNoRunnerHidesBuiltins(t *testing.T) {
	e := setup(t)
	if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
		c.RunnerMode = store.RunnerNone
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	web := e.connect(e.token(store.Token{Name: "web", Connections: store.Scope{Tags: []string{"web"}}, Tools: store.Scope{All: true}}), nil)
	if got := toolNames(t, web); slices.Contains(got, "read_file") || !slices.Contains(got, "tail_log") {
		t.Fatalf("tools without a runner %v", got)
	}
}

func TestToolListFollowsScope(t *testing.T) {
	e := setup(t)
	web := e.connect(e.token(store.Token{Name: "web", Connections: store.Scope{Tags: []string{"web"}}, Tools: store.Scope{All: true}}), nil)
	// Every script on every connection; built-ins where there are roots.
	want := append([]string{"app_status", "list_targets", "read_output", "restart_app", "tail_log"}, builtin.Names()...)
	slices.Sort(want)
	if got := toolNames(t, web); !slices.Equal(got, want) {
		t.Fatalf("web tools %v", got)
	}
	narrow := e.connect(e.token(store.Token{Name: "narrow", Connections: store.Scope{Names: []string{"db-1"}}, Tools: store.Scope{Names: []string{"tail_log"}}}), nil)
	if got := toolNames(t, narrow); !slices.Equal(got, []string{"list_targets", "read_output", "tail_log"}) {
		t.Fatalf("narrow tools %v", got)
	}
	// Tools picked by tag: the script's own, and the automatic ones;
	// deny wins.
	for i, c := range []struct {
		tok  store.Token
		want []string
	}{
		{store.Token{Tools: store.Scope{Tags: []string{"logs"}}}, []string{"list_targets", "tail_log"}},
		{store.Token{Tools: store.Scope{Tags: []string{"logs", "ops"}}}, []string{"list_targets", "restart_app", "tail_log"}},
		{store.Token{Tools: store.Scope{Tags: []string{"writes"}}}, []string{"list_targets", "restart_app"}},
		{store.Token{Tools: store.Scope{Tags: []string{"python"}}}, []string{"app_status", "list_targets"}},
		{store.Token{Tools: store.Scope{Tags: []string{"builtin"}}}, append([]string{"list_targets"}, builtin.Names()...)},
		{store.Token{Tools: store.Scope{All: true, DenyTags: []string{"builtin", "writes"}}}, []string{"app_status", "list_targets", "tail_log"}},
		{store.Token{Tools: store.Scope{Names: []string{"tail_log", "restart_app"}, DenyNames: []string{"tail_log"}}}, []string{"list_targets", "restart_app"}},
	} {
		c.tok.Name, c.tok.Connections.Names = fmt.Sprintf("sel-%d", i), []string{"web-1"}
		cs := e.connect(e.token(c.tok), nil)
		want := slices.Clone(c.want)
		// A token with a script can read the output it keeps; built-ins
		// page instead.
		if slices.ContainsFunc(want, func(n string) bool {
			_, b := builtin.Get(n)
			return n != builtin.ListTargets && !b
		}) {
			want = append(want, builtin.ReadOutput)
		}
		slices.Sort(want)
		if got := toolNames(t, cs); !slices.Equal(got, want) {
			t.Errorf("token %+v: %v, want %v", c.tok, got, want)
		}
	}
	// Built-ins need roots: db-1 has none.
	db := e.connect(e.token(store.Token{Name: "db", Connections: store.Scope{Names: []string{"db-1"}}, Tools: store.Scope{Tags: []string{"builtin"}}}), nil)
	if got := toolNames(t, db); !slices.Equal(got, []string{"list_targets"}) {
		t.Fatalf("built-ins without roots %v", got)
	}

	res, _ := web.ListTools(context.Background(), nil)
	for _, tl := range res.Tools {
		switch tl.Name {
		case "tail_log":
			schema := tl.InputSchema.(map[string]any)
			props := schema["properties"].(map[string]any)
			for _, p := range []string{"log", "lines", "target", "targets", "tags", "dry_run"} {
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
			if m, _ := tl.Meta[TagsMeta].([]any); fmt.Sprint(m) != "[app python script]" {
				t.Errorf("app_status tags in _meta: %v", tl.Meta)
			}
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
	cs := e.connect(e.token(store.Token{Name: "a", Connections: store.Scope{Tags: []string{"prod"}}, Tools: store.Scope{All: true}}), nil)
	res, body := call(t, cs, "tail_log", map[string]any{"target": "web-1", "log": "errors"})
	if res.IsError || body["untrusted_content"] != true {
		t.Fatalf("result %v", body)
	}
	if out := body["stdout"].(string); out != "error at web-1 key [redacted aws key id]\n" {
		t.Fatalf("stdout %q", out)
	}
	if u, ok := e.st.TokenUse("a"); !ok || u.Via != "mcp" || u.Addr != "127.0.0.1" {
		t.Fatalf("token use = %+v %v", u, ok)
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
	cs := e.connect(e.token(store.Token{Name: "a", Connections: store.Scope{Tags: []string{"web"}}, Tools: store.Scope{Names: []string{"tail_log", "restart_app"}}}), nil)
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
		{"tail_log", map[string]any{"tags": []string{"db"}, "log": "app"}, CodeUnknownTarget},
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
	cs := e.connect(e.token(store.Token{Name: "a", Connections: store.Scope{Tags: []string{"prod"}}, Tools: store.Scope{All: true}}), nil)
	res, body := call(t, cs, "tail_log", map[string]any{"tags": []string{"web"}, "log": "app", "dry_run": true})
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
	cs := e.connect(e.token(store.Token{Name: "a", Connections: store.Scope{Names: []string{"stage-1"}}, Tools: store.Scope{All: true}}), func() { changed <- struct{}{} })
	before := toolNames(t, cs)
	if slices.Contains(before, "new_tool") {
		t.Fatal("tool present too early")
	}
	def := mustDef(t, `{"name": "new_tool", "type": "shell", "description": "New.", "params": {"type": "object", "additionalProperties": false, "properties": {}}}`)
	must(t, func() error {
		_, err := e.st.SaveScript(def, []byte("true"), store.ScriptEdit{Mode: store.SaveCreate})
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
	// Deleting the script hides it.
	must(t, func() error { return e.st.DeleteScript("new_tool") })
	deadline := time.Now().Add(5 * time.Second)
	for slices.Contains(toolNames(t, cs), "new_tool") {
		if time.Now().After(deadline) {
			t.Fatal("tool still listed after delete")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestLiveRetag: a token that picks tools by tag sees a script as soon as
// it is tagged, without reconnecting.
func TestLiveRetag(t *testing.T) {
	e := setup(t)
	changed := make(chan struct{}, 10)
	cs := e.connect(e.token(store.Token{Name: "db", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{Tags: []string{"db"}}}),
		func() { changed <- struct{}{} })
	if got := toolNames(t, cs); !slices.Equal(got, []string{"list_targets"}) {
		t.Fatalf("before %v", got)
	}
	def := mustDef(t, statusDef)
	def.Tags = []string{"db"}
	must(t, func() error {
		_, err := e.st.SaveScript(def, []byte("echo hi\n"), store.ScriptEdit{Mode: store.SaveUpdate})
		return err
	})
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no tools/list_changed")
	}
	if got := toolNames(t, cs); !slices.Equal(got, []string{"app_status", "list_targets", "read_output"}) {
		t.Fatalf("after retag %v", got)
	}
	tools, err := ToolsFor(e.st, store.Token{Name: "db", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{Tags: []string{"db"}}})
	if err != nil || len(tools) != 1 || tools[0].Name != "app_status" || tools[0].Reason != "tag:db" || !slices.Equal(tools[0].Targets, []string{"web-1"}) {
		t.Fatalf("ToolsFor %+v %v", tools, err)
	}
}

func TestTokenChecks(t *testing.T) {
	e := setup(t)
	secret := e.token(store.Token{Name: "a", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"web-1"}}})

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
	other := e.token(store.Token{Name: "b", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"db-1"}}})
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
		_, err := e.st.UpdateToken("a", func(tk *store.Token) error { tk.Tools.Names = []string{"tail_log"}; tk.Tools.All = false; return nil })
		return err
	})
	// The session may have dropped the tool already (unknown tool), or the
	// call reaches the gateway, which refuses it.
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "restart_app", Arguments: map[string]any{"target": "web-1"}}); err == nil {
		text := res.Content[0].(*mcp.TextContent).Text
		if !res.IsError || !strings.Contains(text, `"`+CodeInvalidParams+`"`) {
			t.Fatalf("narrowed token still ran restart_app: %s", text)
		}
	}

	// Revocation ends the session.
	must(t, func() error { return e.st.RevokeToken("a") })
	if _, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets"}); err == nil {
		t.Fatal("revoked token still works")
	}
}

func TestRateLimit(t *testing.T) {
	e := setup(t)
	cs := e.connect(e.token(store.Token{Name: "a", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"web-1"}}, RatePerMinute: 2}), nil)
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
	cs := e.connect(e.token(store.Token{Name: "a", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"web-1"}}}), nil)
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

// ownerAPI is the owner running a tool through the API.
var ownerAPI = audit.Actor{Name: "laptop", Kind: access.KindOwner, Via: audit.ViaAPI, Addr: "192.0.2.7"}

func TestRunAsOwner(t *testing.T) {
	e := setup(t)
	isErr, res, err := e.gw.RunAsOwner(context.Background(), ownerAPI, "tail_log", "db-1", map[string]json.RawMessage{"log": json.RawMessage(`"app"`)}, true)
	if err != nil || isErr {
		t.Fatalf("%v %v %s", isErr, err, res)
	}
	if c := e.tr.Calls(); len(c) != 1 || c[0].Connection != "db-1" || !c[0].Request.DryRun {
		t.Fatalf("%+v", c)
	}
	if _, _, err := e.gw.RunAsOwner(context.Background(), ownerAPI, "tail_log", "db-1", map[string]json.RawMessage{"target": json.RawMessage(`"web-1"`)}, false); err == nil {
		t.Fatal("reserved parameter accepted")
	}
	// db-1 has no roots, so no built-ins.
	isErr, res, _ = e.gw.RunAsOwner(context.Background(), ownerAPI, "read_file", "db-1", map[string]json.RawMessage{"root": json.RawMessage(`"logs"`), "path": json.RawMessage(`"x"`)}, false)
	if !isErr || !strings.Contains(string(res), CodeInvalidParams) {
		t.Fatalf("tool not on connection: %v %s", isErr, res)
	}
}

// TestAuditRecords: every call is recorded once, with who made it and how
// they came, list_targets and refusals included.
func TestAuditRecords(t *testing.T) {
	e := setup(t)
	cs := e.connect(e.token(store.Token{Name: "a", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}}), nil)
	call(t, cs, "list_targets", map[string]any{})
	call(t, cs, "tail_log", map[string]any{"target": "web-1", "log": "app"})
	call(t, cs, "tail_log", map[string]any{"target": "db-1", "log": "app"})
	if _, _, err := e.gw.RunAsOwner(context.Background(), ownerAPI, "tail_log", "db-1", map[string]json.RawMessage{"log": json.RawMessage(`"app"`)}, false); err != nil {
		t.Fatal(err)
	}
	recs, _ := e.ring.Read(0, audit.Filter{}, 0)
	if len(recs) != 4 {
		t.Fatalf("%d records: %+v", len(recs), recs)
	}
	for i, want := range []struct {
		actor, kind, via, addr, tool, target string
		ok                                   bool
	}{
		{"a", access.KindAgent, audit.ViaMCP, "127.0.0.1", "list_targets", "", true},
		{"a", access.KindAgent, audit.ViaMCP, "127.0.0.1", "tail_log", "web-1", true},
		{"a", access.KindAgent, audit.ViaMCP, "127.0.0.1", "tail_log", "", false}, // a target outside the token's scope
		{"laptop", access.KindOwner, audit.ViaAPI, "192.0.2.7", "tail_log", "db-1", true},
	} {
		r := recs[i]
		if r.Type != audit.ToolCall || r.Str(audit.KeyActor) != want.actor || r.Str(audit.KeyActorKind) != want.kind ||
			r.Str(audit.KeyVia) != want.via || r.Str(audit.KeyAddr) != want.addr || r.Str(audit.KeyTool) != want.tool ||
			r.Str(audit.KeyTarget) != want.target || r.OK() != want.ok || r.Str("request_id") == "" {
			t.Errorf("record %d = %+v", i, r)
		}
	}
	if recs[0].Attrs["targets"] != int64(1) {
		t.Errorf("list_targets record = %+v", recs[0])
	}
	// The filter finds the owner's run by who ran it.
	if mine, _ := e.ring.Read(0, audit.Filter{Actor: "laptop"}, 0); len(mine) != 1 {
		t.Errorf("owner's records: %+v", mine)
	}
}

// TestServicesInTargets: a token sees the names and descriptions of the
// services it may open, and a stream script is never a tool.
func TestServicesInTargets(t *testing.T) {
	e := setup(t)
	stream := mustDef(t, `{"name":"db_dump","type":"shell","description":"Dump a database.","stream":true,
		"params":{"type":"object","additionalProperties":false,"properties":{}}}`)
	must(t, func() error {
		_, err := e.st.SaveScript(stream, []byte("cat\n"), store.ScriptEdit{Mode: store.SaveCreate})
		return err
	})
	must(t, func() error {
		_, err := e.st.UpdateConnection("db-1", func(c *store.Connection) error {
			c.Services = map[string]store.Service{
				"sql":  {Port: 5432, Description: "The shop database."},
				"dump": {Script: "db_dump"},
				"mail": {Port: 25},
			}
			return nil
		})
		return err
	})
	cs := e.connect(e.token(store.Token{Name: "db", Connections: store.Scope{Tags: []string{"prod"}}, Tools: store.Scope{All: true}, Services: []string{"sql", "dump", "ftp"}}), nil)
	if got := toolNames(t, cs); slices.Contains(got, "db_dump") {
		t.Fatalf("a stream script is listed as a tool: %v", got)
	}
	res, body := call(t, cs, "list_targets", map[string]any{})
	if res.IsError {
		t.Fatalf("list_targets: %v", body)
	}
	raw, _ := json.Marshal(body)
	for _, want := range []string{`"services":[{"name":"dump"},{"description":"The shop database.","name":"sql"}]`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("list_targets lacks %s:\n%s", want, raw)
		}
	}
	for _, bad := range []string{"5432", "db_dump", "mail", "ftp"} {
		if strings.Contains(string(raw), bad) {
			t.Errorf("list_targets shows %q:\n%s", bad, raw)
		}
	}
	// The owner cannot run it as a tool either.
	isErr, out, err := e.gw.RunAsOwner(context.Background(), ownerAPI, "db_dump", "db-1", nil, false)
	if err != nil || !isErr || !strings.Contains(string(out), "unknown tool") {
		t.Fatalf("stream script as a tool: %v %s %v", isErr, out, err)
	}
}
