package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

// The leak test fills every connection field an agent must never learn
// with a distinctive marker, drives the gateway through every path that
// produces agent-visible text, and asserts that no marker appears in any
// HTTP response. Connection names, labels and descriptions are meant to be
// visible and carry no markers. Script stdout is the target's own data and
// is not policed, except that rewrites must apply.

const (
	canaryHost     = "canaryhost-7f3a.internal"
	canaryHost2    = "10.77.31.99"
	canaryUser     = "canaryuser9"
	canaryUser2    = "canaryuser7"
	canaryPort     = 47913
	canaryCred     = "canarycred"
	canaryRoot     = "/srv/canaryroot/logs"
	canaryInterp   = "/opt/canaryinterp/bin/python3"
	canaryVarValue = "canaryvarvalue"
	canaryGroup    = "canarygroup"
	canaryToken    = "canarytoken"
)

// capture records every response an agent's HTTP client receives.
type capture struct {
	mu  sync.Mutex
	buf bytes.Buffer
	// scenario labels what is being captured, for failure messages.
	scenario string
	canaries []string
	seen     map[string]string // canary -> scenario that leaked it
}

func (c *capture) set(s string) {
	c.check()
	c.mu.Lock()
	c.scenario = s
	c.mu.Unlock()
}

func (c *capture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

type teeBody struct {
	io.ReadCloser
	w io.Writer
}

func (t teeBody) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 {
		_, _ = t.w.Write(p[:n])
	}
	return n, err
}

// recorder is a RoundTripper that adds a bearer token and tees responses
// into a capture.
type recorder struct {
	token string
	cap   *capture
	sid   *atomic.Value
}

func (r recorder) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(r.cap, "HTTP %d\n", resp.StatusCode)
	_ = resp.Header.Write(r.cap)
	if r.sid != nil {
		if s := resp.Header.Get("Mcp-Session-Id"); s != "" {
			r.sid.Store(s)
		}
	}
	resp.Body = teeBody{ReadCloser: resp.Body, w: r.cap}
	return resp, nil
}

type leakEnv struct {
	*env
	cap     *capture
	canary  []string
	hostKey string
}

func setupLeak(t *testing.T) *leakEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, k, _ := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	key, _ := sshkey.Generate("canarykeycomment")
	hostKey, _ := sshkey.Generate("canaryhostkey")
	must(t, func() error {
		_, err := st.PutCredential(store.Credential{Name: canaryCred, Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false)
		return err
	})
	for _, d := range []string{tailDef, restartDef, statusDef} {
		def := mustDef(t, d)
		must(t, func() error { _, err := st.SaveScript(def, []byte("echo hi\n"), "", store.SaveCreate); return err })
	}
	must(t, func() error {
		_, err := st.CreateGroup(store.Group{Name: canaryGroup, Scripts: []string{"tail_log", "restart_app", "app_status"},
			Builtins: []string{"read_file", "list_dir"}})
		return err
	})
	for _, c := range []store.Connection{
		{Name: "web-1", Host: canaryHost, User: canaryUser, Description: "Front web server.",
			Rewrite: []store.Rewrite{{From: canaryHost, To: "web-1"}}},
		{Name: "web-2", Host: canaryHost2, User: canaryUser2, Rewrite: []store.Rewrite{{From: canaryHost2, To: "web-2"}}},
	} {
		c.Port = canaryPort
		c.Credential = canaryCred
		c.HostKey = hostKey.Public
		c.Labels = map[string]string{"env": "prod", "role": "web"}
		c.Groups = []string{canaryGroup}
		c.Roots = map[string]string{"logs": canaryRoot}
		c.Interpreters = map[string]string{"python": canaryInterp}
		c.Vars = map[string]string{"APP": canaryVarValue}
		c.RunnerMode = store.RunnerKept
		must(t, func() error { _, err := st.CreateConnection(c); return err })
	}
	tr := &fake.Transport{}
	gw := New(Config{Store: st, Transport: tr})
	t.Cleanup(gw.Close)
	srv := httptest.NewServer(gw.Handler())
	t.Cleanup(srv.Close)

	field := func(s string) string { return strings.Fields(s)[1][20:60] }
	le := &leakEnv{
		env: &env{t: t, st: st, tr: tr, gw: gw, srv: srv},
		cap: &capture{seen: map[string]string{}},
		canary: []string{
			canaryHost, canaryHost2, canaryUser, canaryUser2, fmt.Sprintf(":%d", canaryPort), fmt.Sprintf("port %d", canaryPort),
			canaryCred, "canarykeycomment", "canaryhostkey", field(key.Public), key.Fingerprint,
			field(hostKey.Public), hostKey.Fingerprint, "canaryroot", "canaryinterp", canaryVarValue,
			canaryGroup, canaryToken, "kept", "ephemeral", "airlock-runner", ".airlock",
		},
		hostKey: hostKey.Public,
	}
	le.cap.canaries = le.canary
	return le
}

// check looks for canaries in what was captured since the last check.
func (c *capture) check() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.buf.Len() == 0 {
		return
	}
	low := strings.ToLower(c.buf.String())
	c.buf.Reset()
	for _, k := range c.canaries {
		if strings.Contains(low, strings.ToLower(k)) {
			if _, dup := c.seen[k]; !dup {
				c.seen[k] = c.scenario
			}
		}
	}
}

// failingErrors returns every kind of transport failure, each carrying all
// the canaries in its message.
func (le *leakEnv) failingErrors() []error {
	detail := fmt.Sprintf("dial tcp %s:%d user %s@%s key %s cred %s root %s interp %s var %s host key %s ~/.airlock/airlock-runner",
		canaryHost2, canaryPort, canaryUser, canaryHost, le.canary[9], canaryCred, canaryRoot, canaryInterp, canaryVarValue, le.hostKey)
	return []error{
		fmt.Errorf("%w: %s", transport.ErrUnreachable, detail),
		fmt.Errorf("%w: %s", transport.ErrAuth, detail),
		fmt.Errorf("%w: %s", transport.ErrHostKey, detail),
		fmt.Errorf("%w: %s", transport.ErrBreaker, detail),
		fmt.Errorf("%w: %s", transport.ErrRunner, detail),
		fmt.Errorf("%w: %s", vault.ErrSealed, detail),
		fmt.Errorf("%w: %s", context.DeadlineExceeded, detail),
		errors.New(detail),
	}
}

func (le *leakEnv) connect(secret string) *mcp.ClientSession {
	le.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "leak", Version: "1"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint: le.srv.URL, HTTPClient: &http.Client{Transport: recorder{token: secret, cap: le.cap}}, MaxRetries: -1,
	}, nil)
	if err != nil {
		le.t.Fatal(err)
	}
	le.t.Cleanup(func() { cs.Close() })
	return cs
}

// try calls a tool and ignores the outcome; only the captured bytes matter.
func try(cs *mcp.ClientSession, name string, args any) {
	_, _ = cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
}

// raw posts a JSON-RPC body to /mcp with the given headers.
func (le *leakEnv) raw(token, sid, body string) {
	req, _ := http.NewRequest("POST", le.srv.URL, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	resp, err := (&http.Client{Transport: recorder{token: token, cap: le.cap}}).Do(req)
	if err != nil {
		le.t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

func TestLeak(t *testing.T) {
	le := setupLeak(t)
	tok := func(tk store.Token) string { return le.token(tk) }

	secret := tok(store.Token{Name: canaryToken, Labels: map[string]string{"env": "prod"}, AllTools: true})

	le.cap.set("initialize")
	cs := le.connect(secret)

	le.cap.set("tools/list")
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}

	le.cap.set("list_targets")
	try(cs, "list_targets", map[string]any{})
	try(cs, "list_targets", map[string]any{"labels": map[string]string{"role": "web"}})
	try(cs, "list_targets", map[string]any{"bogus": 1})

	le.cap.set("success with rewrite")
	le.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, RequestID: req.RequestID, Stdout: "hello from " + conn.Host + "\n",
			Stderr: "warn on " + conn.Host}, nil
	}
	try(cs, "tail_log", map[string]any{"target": "web-1", "log": "app"})
	le.cap.set("fan-out by targets")
	try(cs, "tail_log", map[string]any{"targets": []string{"web-1", "web-2"}, "log": "app"})
	le.cap.set("fan-out by labels")
	try(cs, "tail_log", map[string]any{"labels": map[string]string{"role": "web"}, "log": "app", "dry_run": true})
	le.cap.set("built-in")
	try(cs, "read_file", map[string]any{"target": "web-1", "root": "logs", "path": "app.log"})

	le.cap.set("structured output")
	le.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, Stdout: `{"up": true}`}, nil
	}
	try(cs, "app_status", map[string]any{"target": "web-1"})
	le.cap.set("output mismatch")
	le.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, Stdout: "nope"}, nil
	}
	try(cs, "app_status", map[string]any{"target": "web-1"})

	le.cap.set("truncated and timed out")
	le.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, ExitCode: -1, TimedOut: true, Truncated: true, Stdout: "partial"}, nil
	}
	try(cs, "tail_log", map[string]any{"target": "web-1", "log": "app"})

	le.cap.set("refusals")
	for _, c := range []struct {
		tool string
		args any
	}{
		{"tail_log", map[string]any{"log": "app"}},
		{"tail_log", map[string]any{"target": "nowhere", "log": "app"}},
		{"tail_log", map[string]any{"targets": []string{"web-1", "nowhere"}, "log": "app"}},
		{"tail_log", map[string]any{"labels": map[string]string{"role": "db"}, "log": "app"}},
		{"tail_log", map[string]any{"target": "web-1", "log": "secrets"}},
		{"tail_log", map[string]any{"target": "web-1", "log": "app", "lines": "many"}},
		{"tail_log", map[string]any{"target": "web-1", "targets": []string{"web-2"}, "log": "app"}},
		{"restart_app", map[string]any{"target": "web-1", "dry_run": true}},
		{"restart_app", map[string]any{"targets": []string{"web-1"}}},
		{"read_file", map[string]any{"target": "web-1", "root": "nope", "path": "../../etc/passwd"}},
		{"no_such_tool", map[string]any{"target": "web-1"}},
		{"tail_log", "not an object"},
	} {
		try(cs, c.tool, c.args)
	}

	for _, err := range le.failingErrors() {
		le.cap.set(fmt.Sprintf("transport error %v", errors.Unwrap(err)))
		le.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
			return protocol.Response{}, err
		}
		try(cs, "restart_app", map[string]any{"target": "web-1"})
		try(cs, "tail_log", map[string]any{"targets": []string{"web-1", "web-2"}, "log": "app"})
	}

	// A runner can only know its own connection's details.
	runnerMsg := func(c store.Connection) string {
		return fmt.Sprintf("open %s/x: no such file; /home/%s/.airlock/airlock-runner; %s on %s:%d as %s; var %s",
			c.Roots["logs"], c.User, c.Interpreters["python"], strings.ToUpper(c.Host), c.Port, c.User, c.Vars["APP"])
	}
	for _, code := range []string{
		protocol.CodeBadRequest, protocol.CodeUnknownTool, protocol.CodeInvalidDefinition, protocol.CodeInterpreter,
		protocol.CodeInvalidParams, protocol.CodeDryRunUnsupported, protocol.CodeUnknownRoot, protocol.CodeNotFound,
		protocol.CodeInternal, "something_new",
	} {
		le.cap.set("runner error " + code)
		le.tr.RunFunc = func(_ context.Context, c store.Connection, _ protocol.Request) (protocol.Response, error) {
			return protocol.Response{V: 1, Error: &protocol.Error{Code: code, Message: runnerMsg(c)}}, nil
		}
		try(cs, "read_file", map[string]any{"target": "web-1", "root": "logs", "path": "x"})
		try(cs, "tail_log", map[string]any{"labels": map[string]string{"env": "prod"}, "log": "app"})
	}

	le.cap.set("rate limited")
	limited := le.connect(tok(store.Token{Name: canaryToken + "-rl", Connections: []string{"web-1"}, AllTools: true, RatePerMinute: 1}))
	try(limited, "restart_app", map[string]any{"target": "web-1"})
	try(limited, "restart_app", map[string]any{"target": "web-1"})

	le.cap.set("http: no token, junk token, owner token")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
	_, owner, _ := le.st.CreateToken(store.Token{Name: canaryToken + "-owner", Kind: store.TokenOwner})
	for _, s := range []string{"", "alk_junk", owner} {
		le.raw(s, "", initBody)
	}

	le.cap.set("http: disallowed address")
	le.raw(tok(store.Token{Name: canaryToken + "-cidr", AllTools: true, Connections: []string{"web-1"}, CIDRs: []string{"192.0.2.0/24"}}), "", initBody)

	le.cap.set("http: cross-token session")
	sid := &atomic.Value{}
	c := mcp.NewClient(&mcp.Implementation{Name: "leak", Version: "1"}, nil)
	first, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: le.srv.URL,
		HTTPClient: &http.Client{Transport: recorder{token: secret, cap: le.cap, sid: sid}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	other := tok(store.Token{Name: canaryToken + "-other", AllTools: true, Connections: []string{"web-2"}})
	le.raw(other, sid.Load().(string), `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	le.raw(secret, "not-a-session", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)

	le.cap.set("revoked mid-session")
	must(t, func() error { return le.st.RevokeToken(canaryToken) })
	try(cs, "restart_app", map[string]any{"target": "web-1"})

	le.cap.check()
	for k, s := range le.cap.seen {
		t.Errorf("%q leaked in %q", k, s)
	}
}

// TestResultFields pins the result envelope: a new field must be added
// here deliberately, after checking it cannot carry connection details.
func TestResultFields(t *testing.T) {
	allowed := map[string]bool{"target": true, "ok": true, "exit_code": true, "stdout": true, "stderr": true,
		"data": true, "timed_out": true, "truncated": true, "dry_run": true, "error": true, "results": true,
		"untrusted_content": true}
	r := Result{Target: "t", OK: true, ExitCode: 1, Stdout: "x", Stderr: "y", Data: 1, TimedOut: true, Truncated: true,
		DryRun: true, Error: &AgentError{Code: "c", Message: "m"}}
	b, _ := json.Marshal(envelope{Result: &r, Results: []Result{r}, UntrustedContent: true})
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if !allowed[k] {
			t.Errorf("result envelope has field %q", k)
		}
	}
	b, _ = json.Marshal(Target{Name: "t", Description: "d", Labels: map[string]string{"a": "b"}, Tools: []string{"x"}})
	m = nil
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if k != "name" && k != "description" && k != "labels" && k != "tools" {
			t.Errorf("list_targets entry has field %q", k)
		}
	}
}

func TestScrub(t *testing.T) {
	conn := store.Connection{Host: "Db.Example.com", User: "pg", Port: 2201,
		Roots: map[string]string{"logs": "/var/log/app"}, Interpreters: map[string]string{"python": "/opt/py/bin/python3"},
		Vars: map[string]string{"A": "x", "B": "s3cretvalue"}}
	for in, want := range map[string]string{
		"path leaves the root":                    "path leaves the root",
		"no such file or directory":               "no such file or directory",
		"lines: must be at most 100":              "lines: must be at most 100",
		"x: unknown value":                        "x: unknown value",
		"open /var/log/app/x: denied":             "open [redacted]/x: denied",
		"db.example.com:2201 refused":             "[redacted][redacted] refused",
		"/home/pg/.airlock/airlock-runner failed": "[redacted] failed",
		"read logs/app.log (/etc/shadow)":         "read logs/app.log ([redacted])",
		"token s3cretvalue":                       "token [redacted]",
		"user pg here":                            "user [redacted] here",
	} {
		if got := scrub(in, conn); got != want {
			t.Errorf("scrub(%q) = %q, want %q", in, got, want)
		}
	}
}
