package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/database"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/testcert"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/vault"
)

// The leak test fills every connection field an agent must never learn
// with a distinctive marker, drives the gateway through every path that
// produces agent-visible text, and asserts that no marker appears in any
// HTTP response. Connection names, tags and descriptions are meant to be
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
		must(t, func() error {
			_, err := st.SaveScript(def, []byte("echo hi\n"), store.ScriptEdit{Mode: store.SaveCreate})
			return err
		})
	}
	for _, c := range []store.Connection{
		{Name: "web-1", Host: canaryHost, User: canaryUser, Description: "Front web server.",
			Rewrite: []store.Rewrite{{From: canaryHost, To: "web-1"}}},
		{Name: "web-2", Host: canaryHost2, User: canaryUser2, Rewrite: []store.Rewrite{{From: canaryHost2, To: "web-2"}}},
	} {
		c.Port = canaryPort
		c.Credential = canaryCred
		c.HostKey = hostKey.Public
		c.Tags = []string{"prod", "web"}
		c.Roots = map[string]string{"logs": canaryRoot}
		c.Interpreters = map[string]string{"python": canaryInterp}
		c.Vars = map[string]string{"APP": canaryVarValue}
		c.RunnerMode = store.RunnerKept
		must(t, func() error { _, err := st.CreateConnection(c); return err })
	}
	// A connection the token denies, and one it never reaches: their
	// tags and names must not reach an agent.
	for _, c := range []store.Connection{
		{Name: "canarydenied", Host: "10.9.9.9", User: "u", Tags: []string{"canarydenytag", "prod"}},
		{Name: "canaryoutside", Host: "10.9.9.8", User: "u", Tags: []string{"canaryouttag"}},
	} {
		c.Credential, c.HostKey = canaryCred, hostKey.Public
		must(t, func() error { _, err := st.CreateConnection(c); return err })
	}
	// Tunnel services: agents see their names and descriptions, never
	// where they end.
	stream := mustDef(t, `{"name":"canarystream","type":"shell","description":"canarystreamdesc","stream":true,"tags":["canarytag"],
		"params":{"type":"object","additionalProperties":false,"properties":{"db":{"type":"string","enum":["canaryparam"]}}}}`)
	must(t, func() error {
		_, err := st.SaveScript(stream, []byte("cat canarystreambody\n"), store.ScriptEdit{Mode: store.SaveCreate})
		return err
	})
	must(t, func() error {
		_, err := st.UpdateConnection("web-1", func(c *store.Connection) error {
			c.Services = map[string]store.Service{
				"sql":  {Port: 47914, Description: "The shop database."},
				"pg":   {Socket: "/run/canarysocket/pg.sock"},
				"dump": {Script: "canarystream", Params: map[string]json.RawMessage{"db": json.RawMessage(`"canaryparam"`)}},
			}
			return nil
		})
		return err
	})
	// A secret: neither its name nor its value reaches an agent.
	must(t, func() error {
		_, err := st.SetConnectionSecret("web-1", "CANARYSECRETNAME", []byte("canarysecretvalue"), k)
		return err
	})
	// Database servers: their address, login and connection, and the
	// policies on them.
	cert, ca := testcert.New(t, time.Now().Add(time.Hour), "canarycert.internal")
	direct, _ := testcert.PostgreSQL(t, &cert)
	for _, d := range []store.DatabaseServer{
		{Name: "test", Description: "The test server.", Tags: []string{"prod"}, Host: "canarydbhost.internal", Port: 47915},
		{Name: "dev", Host: "localhost", Port: direct, CA: ca},
		{Name: "maria", Engine: store.EngineMariaDB, Host: "canarydbhost.internal", Compress: true},
		{Name: "canaryhiddendb"},
	} {
		d.Connection, d.User = "web-1", "canarydbuser"
		if d.Engine == "" {
			d.Engine = store.EnginePostgreSQL
		}
		if d.Name == "dev" { // airlockd connects to this one itself, and finds a certificate for another name
			d.Connection = ""
		}
		must(t, func() error { _, err := st.CreateDatabaseServer(d); return err })
		must(t, func() error { _, err := st.SetDatabasePassword(d.Name, []byte("canarydbpassword"), k); return err })
	}
	for _, p := range []store.DatabasePolicy{
		{Name: "canarypolicy", Description: "canarypolicytext", Databases: []string{"shop"}, DenyTables: []string{"canarytable"}},
		{Name: "canarypolicy2", Databases: []string{"canarycloseddb"}},
	} {
		p.Servers.Names = []string{"test"}
		must(t, func() error { _, err := st.CreateDatabasePolicy(p); return err })
	}
	tr := &fake.Transport{}
	reg := live.New(live.Config{Store: st})
	vs := &vault.State{}
	vs.Set(k)
	dbs, err := database.New(database.Config{Store: st, Vault: vs, Transport: tr, Access: access.New(st, nil), Live: reg,
		BackupsDir: filepath.Join(t.TempDir(), "canarybackups")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(dbs.Close)
	t.Cleanup(func() { _ = reg.Close(context.Background()) })
	shells := shell.New(shell.Config{Store: st, Transport: tr, Recordings: &recording.Store{Dir: filepath.Join(t.TempDir(), "rec")}, Live: reg})
	gw := New(Config{Store: st, Transport: tr, Shells: shells, Databases: dbs})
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
			"canarytag", canaryToken, "kept", "ephemeral", "airlock-runner", ".airlock",
			"47914", "canarysocket", "canarystream", "canaryparam",
			"canarydenied", "canarydenytag", "canaryoutside", "canaryouttag",
			"canarysecretname", "canarysecretvalue",
			"canarydbhost", "47915", "canarycert", "x509", "certificate", fmt.Sprintf(":%d", direct), fmt.Sprintf("port %d", direct), "canarypolicy", "canarytable", "canarycloseddb", "canarydbuser", "canarydbpassword", "canaryhiddendb", "canarybackups", "compress",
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

	secret := tok(store.Token{Name: canaryToken, Connections: store.Scope{Tags: []string{"prod"}, DenyTags: []string{"canarydenytag"}}, Tools: store.Scope{All: true},
		Services: []string{"sql", "pg", "dump"}})

	le.cap.set("initialize")
	cs := le.connect(secret)

	le.cap.set("tools/list")
	if _, err := cs.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	// run_command gives up the guarantee this test checks, so it must
	// take both switches: neither is on here.
	if slices.Contains(toolNames(t, cs), builtin.RunCommand) {
		t.Fatal("run_command listed without the shell switches")
	}

	le.cap.set("list_targets")
	try(cs, "list_targets", map[string]any{})
	try(cs, "list_targets", map[string]any{"tags": []string{"web"}})
	try(cs, "list_targets", map[string]any{"bogus": 1})

	le.cap.set("success with rewrite")
	le.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, RequestID: req.RequestID, Stdout: "hello from " + conn.Host + "\n",
			Stderr: "warn on " + conn.Host}, nil
	}
	try(cs, "tail_log", map[string]any{"target": "web-1", "log": "app"})
	le.cap.set("fan-out by targets")
	try(cs, "tail_log", map[string]any{"targets": []string{"web-1", "web-2"}, "log": "app"})
	le.cap.set("fan-out by tags")
	try(cs, "tail_log", map[string]any{"tags": []string{"web"}, "log": "app", "dry_run": true})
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

	// Output too big to return is kept: what read_output and the
	// resource give back is rewritten like the inline copy.
	le.cap.set("full output")
	le.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: 1, OK: true, RequestID: req.RequestID,
			Stdout: strings.Repeat("x", 2<<20) + "\nlast line from " + conn.Host + "\n", Stderr: "warn on " + conn.Host}, nil
	}
	if res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tail_log",
		Arguments: map[string]any{"target": "web-1", "log": "app"}}); err == nil {
		var body struct {
			Full *Kept `json:"full_output"`
		}
		if json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &body) != nil || body.Full == nil {
			t.Fatal("no full_output")
		}
		for _, stream := range []string{"stdout", "stderr"} {
			try(cs, builtin.ReadOutput, map[string]any{"id": body.Full.ID, "stream": stream, "offset": 2 << 20})
		}
		_, _ = cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: body.Full.URI})
	}
	try(cs, builtin.ReadOutput, map[string]any{"id": "out_00000000000000000000000000000000"})

	le.cap.set("refusals")
	for _, c := range []struct {
		tool string
		args any
	}{
		{"tail_log", map[string]any{"log": "app"}},
		{"tail_log", map[string]any{"target": "nowhere", "log": "app"}},
		{"tail_log", map[string]any{"targets": []string{"web-1", "nowhere"}, "log": "app"}},
		{"tail_log", map[string]any{"tags": []string{"db"}, "log": "app"}},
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
		try(cs, "tail_log", map[string]any{"tags": []string{"prod"}, "log": "app"})
	}

	le.cap.set("rate limited")
	limited := le.connect(tok(store.Token{Name: canaryToken + "-rl", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}, RatePerMinute: 1}))
	try(limited, "restart_app", map[string]any{"target": "web-1"})
	try(limited, "restart_app", map[string]any{"target": "web-1"})

	le.cap.set("http: no token, junk token, owner token")
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
	_, owner, _ := le.st.CreateToken(store.Token{Name: canaryToken + "-owner", Kind: store.TokenOwner})
	for _, s := range []string{"", "alk_junk", owner} {
		le.raw(s, "", initBody)
	}

	le.cap.set("http: disallowed address")
	le.raw(tok(store.Token{Name: canaryToken + "-cidr", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"web-1"}}, CIDRs: []string{"192.0.2.0/24"}}), "", initBody)

	le.cap.set("http: cross-token session")
	sid := &atomic.Value{}
	c := mcp.NewClient(&mcp.Implementation{Name: "leak", Version: "1"}, nil)
	first, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: le.srv.URL,
		HTTPClient: &http.Client{Transport: recorder{token: secret, cap: le.cap, sid: sid}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	other := tok(store.Token{Name: canaryToken + "-other", Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{"web-2"}}})
	le.raw(other, sid.Load().(string), `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)
	le.raw(secret, "not-a-session", `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`)

	le.cap.set("runner mode none")
	must(t, func() error {
		_, err := le.st.UpdateConnection("web-1", func(c *store.Connection) error { c.RunnerMode = store.RunnerNone; return nil })
		return err
	})
	le.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Fail(req.RequestID, protocol.CodeInterpreter, "/home/"+conn.User+"/x: not owned by root on "+conn.Host), nil
	}
	ns := le.connect(secret)
	if _, err := ns.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	try(ns, "list_targets", map[string]any{})
	try(ns, "read_file", map[string]any{"target": "web-1", "root": "logs", "path": "app.log"})
	try(ns, "tail_log", map[string]any{"target": "web-1", "log": "app"})

	// With both switches on, what a command prints is the server's own and
	// not checked, but airlock's errors stay neutral.
	must(t, func() error {
		_, err := le.st.UpdateConnection("web-1", func(c *store.Connection) error { c.AllowShell = true; return nil })
		return err
	})
	sh := le.connect(tok(store.Token{Name: "shelltoken", Connections: store.Scope{Names: []string{"web-1"}}, Shell: true}))
	le.cap.set("run_command listing")
	if _, err := sh.ListTools(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	try(sh, "list_targets", map[string]any{})
	for i, failure := range le.failingErrors() {
		le.cap.set(fmt.Sprintf("run_command transport error %d", i))
		le.tr.SessionFunc = func(context.Context, store.Connection, transport.SessionRequest) (transport.Session, error) {
			return nil, failure
		}
		try(sh, builtin.RunCommand, map[string]any{"target": "web-1", "command": "uptime"})
	}
	le.cap.set("run_command refusals")
	try(sh, builtin.RunCommand, map[string]any{"target": "web-2", "command": "uptime"})
	try(sh, builtin.RunCommand, map[string]any{"target": "web-1", "command": "uptime", "timeout": "1y"})
	try(sh, builtin.RunCommand, map[string]any{"target": "web-1"})

	db := le.connect(tok(store.Token{Name: canaryToken + "-db", Databases: []store.DatabaseGrant{
		{Servers: store.Scope{Names: []string{"test"}}, Actions: []string{store.DBRead, store.DBBackup}},
		{Servers: store.Scope{Names: []string{"dev", "maria"}}, Actions: store.DBActions()}}}))
	le.cap.set("database tools listing")
	if !slices.Contains(toolNames(t, db), builtin.DBTransfer) {
		t.Fatal("db_transfer is not listed")
	}
	databaseCalls := func() {
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{builtin.DBList, map[string]any{}},
			{builtin.DBList, map[string]any{"x": 1}},
			{builtin.DBInspect, map[string]any{"database": "test/shop"}},
			{builtin.DBInspect, map[string]any{"database": "maria/blog"}},
			{builtin.DBInspect, map[string]any{"database": "nope/shop"}},
			{builtin.DBInspect, map[string]any{"database": 5}},
			{builtin.DBTransfer, map[string]any{"from": "test/shop", "to": "dev/shop"}},
			{builtin.DBTransfer, map[string]any{"from": "test/shop", "to": "dev/shop", "dry_run": true}},
			{builtin.DBTransfer, map[string]any{"from": "test/shop", "to": "test/shop"}},
			{builtin.DBTransfer, map[string]any{"from": "test/shop", "to": "dev/shop", "where": map[string]any{"orders": "1=1"}}},
			{builtin.DBBackup, map[string]any{"database": "test/shop", "snapshot": true}},
			{builtin.DBBackup, map[string]any{"database": "test/shop"}},
			{builtin.DBBackups, map[string]any{}},
			{builtin.DBRestore, map[string]any{"backup": "bak_000000000000", "to": "dev/shop"}},
			{builtin.DBInspect, map[string]any{"database": "shop"}},
			{builtin.DBList, map[string]any{"server": "test"}},
			{builtin.DBList, map[string]any{"server": "nope"}},
			{builtin.DBCreate, map[string]any{"database": "dev/x"}},
			{builtin.DBCreate, map[string]any{"database": "test/x"}},
			{builtin.DBDrop, map[string]any{"database": "dev/x"}},
			{builtin.DBDrop, map[string]any{"database": "dev/x", "dry_run": true}},
			{builtin.DBJob, map[string]any{}},
			{builtin.DBJob, map[string]any{"job": "job_000000000000", "wait": "1ms"}},
		} {
			try(db, c.tool, c.args)
		}
	}
	for i, failure := range le.failingErrors() {
		le.cap.set(fmt.Sprintf("database transport error %d", i))
		le.tr.TunnelFunc = func(context.Context, store.Connection, int) (net.Conn, error) { return nil, failure }
		databaseCalls()
	}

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
	b, _ = json.Marshal(Target{Name: "t", Description: "d", Tags: []string{"a"}, Tools: []string{"x"}})
	m = nil
	_ = json.Unmarshal(b, &m)
	for k := range m {
		if k != "name" && k != "description" && k != "tags" && k != "tools" {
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
