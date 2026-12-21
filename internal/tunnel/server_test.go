package tunnel_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type env struct {
	st      *store.Store
	tr      *fake.Transport
	auth    *access.Authority
	live    *live.Registry
	svc     *tunnel.Service
	srv     *httptest.Server
	audit   *syncBuf
	port    int // the echo service, listed on web-1's tunnel_ports
	secrets map[string]string
}

func (e *env) dial(bearer, conn string, port int) (net.Conn, error) {
	return client.New(e.srv.URL, "").DialTunnel(context.Background(), bearer, conn, port, nil)
}

func setup(t *testing.T, limits live.Limits) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, k, _ := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	key, _ := sshkey.Generate("")
	if _, err := st.PutCredential(store.Credential{Name: "key", Kind: store.CredentialSSHKey, PublicKey: key.Public}, key.Private, k, false); err != nil {
		t.Fatal(err)
	}

	// The "server's" loopback service: echo, then a trailer after EOF.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				n, _ := io.Copy(c, c)
				fmt.Fprintf(c, "|%d", n)
			}()
		}
	}()
	e := &env{st: st, audit: &syncBuf{}, port: ln.Addr().(*net.TCPAddr).Port, secrets: map[string]string{}}

	for _, c := range []store.Connection{
		{Name: "web-1", Host: "canaryhost-7f3a.internal", User: "canaryuser9", Credential: "key", TunnelPorts: []int{e.port, 6000}},
		{Name: "web-2", Host: "10.0.0.2", User: "deploy", Credential: "key", TunnelPorts: []int{e.port}},
	} {
		if _, err := st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []store.Token{
		{Name: "agent", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, TunnelPorts: []int{e.port}},
		{Name: "noports", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}},
		{Name: "far", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, TunnelPorts: []int{e.port}, CIDRs: []string{"10.0.0.0/8"}},
		{Name: "owner", Kind: store.TokenOwner},
	} {
		_, secret, err := st.CreateToken(tok)
		if err != nil {
			t.Fatal(err)
		}
		e.secrets[tok.Name] = secret
	}

	e.tr = &fake.Transport{TunnelFunc: func(ctx context.Context, conn store.Connection, port int) (net.Conn, error) {
		if conn.Name == "web-2" {
			return nil, fmt.Errorf("%w: dial canaryhost-7f3a.internal as canaryuser9", transport.ErrBreaker)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", port))
	}}
	log := audit.NewLog(slog.NewJSONHandler(e.audit, nil))
	e.auth = access.New(st, log)
	e.live = live.New(live.Config{Store: st, Grants: e.auth.Grants})
	t.Cleanup(func() { _ = e.live.Close(context.Background()) })
	e.svc = tunnel.New(tunnel.Config{Store: st, Transport: e.tr, Access: e.auth, Live: e.live, Limits: limits, Audit: log})
	e.srv = httptest.NewServer(e.svc.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// roundTrip sends payload, half-closes, and checks the echo and trailer.
func roundTrip(t *testing.T, c net.Conn, payload []byte) {
	t.Helper()
	go func() {
		_, _ = c.Write(payload)
		_ = c.(wire.CloseWriter).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]byte{}, payload...), fmt.Sprintf("|%d", len(payload))...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d", len(got), len(want))
	}
}

func apiErr(t *testing.T, err error) *client.Error {
	t.Helper()
	var ce *client.Error
	if !errors.As(err, &ce) {
		t.Fatalf("err = %v, want an API error", err)
	}
	return ce
}

func TestAgentTunnel(t *testing.T) {
	e := setup(t, live.Limits{})
	c, err := e.dial(e.secrets["agent"], "web-1", e.port)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, bytes.Repeat([]byte("x"), 8<<20))
	c.Close()

	// The close record arrives once the pipe has wound down.
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.audit.String(), `"msg":"tunnel_close"`) {
		if time.Now().After(deadline) {
			t.Fatalf("no close record:\n%s", e.audit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	log := e.audit.String()
	for _, want := range []string{`"msg":"tunnel_open"`, `"actor":"agent","actor_kind":"agent","via":"api","addr":"127.0.0.1","target":"web-1","ok":true`,
		`"bytes_up":8388608`, `"bytes_down":8388616`, `"reason":"closed"`} {
		if !strings.Contains(log, want) {
			t.Errorf("audit lacks %s:\n%s", want, log)
		}
	}
	if n := e.live.Active(live.Tunnel)["web-1"]; n != 0 {
		t.Fatalf("%d tunnels still counted", n)
	}
	if u, ok := e.st.TokenUse("agent"); !ok || u.Via != "tunnel" || u.Addr != "127.0.0.1" {
		t.Fatalf("token use = %+v %v", u, ok)
	}
}

func TestRefusals(t *testing.T) {
	e := setup(t, live.Limits{})
	cases := []struct {
		name, bearer, conn string
		port, status       int
		code               string
	}{
		{"port not on token", e.secrets["agent"], "web-1", 6000, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"port not on connection", e.secrets["agent"], "web-1", 7000, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"connection out of scope", e.secrets["agent"], "web-2", e.port, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"unknown connection", e.secrets["agent"], "nope", e.port, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"token without tunnel ports", e.secrets["noports"], "web-1", e.port, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"address not allowed", e.secrets["far"], "web-1", e.port, http.StatusForbidden, tunnel.CodeNotAllowed},
		{"owner token used directly", e.secrets["owner"], "web-1", e.port, http.StatusUnauthorized, wire.CodeUnauthorized},
		{"unknown token", "alk_nope", "web-1", e.port, http.StatusUnauthorized, wire.CodeUnauthorized},
		{"unknown grant", access.GrantPrefix + "nope", "web-1", e.port, http.StatusUnauthorized, wire.CodeUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.dial(tc.bearer, tc.conn, tc.port)
			ce := apiErr(t, err)
			if ce.Status != tc.status || ce.Code != tc.code {
				t.Fatalf("got %d %s (%s), want %d %s", ce.Status, ce.Code, ce.Message, tc.status, tc.code)
			}
		})
	}

	// No Upgrade header: a plain request is told how to use the endpoint.
	resp, err := http.Get(e.srv.URL + "/tunnel/web-1?port=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("plain GET: %d", resp.StatusCode)
	}
	if len(e.tr.Calls()) != 0 {
		t.Fatal("a refused tunnel reached the transport")
	}
}

func TestGrantTunnel(t *testing.T) {
	e := setup(t, live.Limits{})
	owner, err := e.st.GetToken("owner")
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: e.port, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	c, err := e.dial(secret, "web-1", e.port)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, []byte("select 1;"))
	c.Close()

	// A grant is worth exactly its connection and port.
	if _, err := e.dial(secret, "web-1", 6000); apiErr(t, err).Code != tunnel.CodeNotAllowed {
		t.Fatalf("other port: %v", err)
	}

	// The owner sees why a dial failed; an agent would not.
	s2, _, _ := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-2", Port: e.port, Expires: time.Now().Add(time.Hour)})
	ce := apiErr(t, func() error { _, err := e.dial(s2, "web-2", e.port); return err }())
	if ce.Status != http.StatusServiceUnavailable || !strings.Contains(ce.Message, "blocked") {
		t.Fatalf("owner dial failure: %d %q", ce.Status, ce.Message)
	}

	// Revoking the owner token ends its grants.
	if err := e.st.RevokeToken("owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.dial(secret, "web-1", e.port); apiErr(t, err).Status != http.StatusUnauthorized {
		t.Fatalf("after revoke: %v", err)
	}
}

func TestAgentErrorsAreNeutral(t *testing.T) {
	e := setup(t, live.Limits{})
	if _, err := e.st.UpdateToken("agent", func(tok *store.Token) error {
		tok.Connections.Names = []string{"web-1", "web-2"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := e.dial(e.secrets["agent"], "web-2", e.port)
	ce := apiErr(t, err)
	if ce.Status != http.StatusServiceUnavailable || ce.Message != transport.Neutral {
		t.Fatalf("agent sees %d %q", ce.Status, ce.Message)
	}
	// The detail is in the audit log only.
	if !strings.Contains(e.audit.String(), "canaryhost-7f3a.internal") {
		t.Fatal("audit lacks the failure detail")
	}
}

func TestPerConnectionLimit(t *testing.T) {
	e := setup(t, live.Limits{PerConnection: 1})
	c, err := e.dial(e.secrets["agent"], "web-1", e.port)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.dial(e.secrets["agent"], "web-1", e.port); apiErr(t, err).Status != http.StatusTooManyRequests {
		t.Fatalf("second tunnel: %v", err)
	}
	c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for e.live.Active(live.Tunnel)["web-1"] != 0 {
		if time.Now().After(deadline) {
			t.Fatal("slot not freed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	c, err = e.dial(e.secrets["agent"], "web-1", e.port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

// Revoking an agent token ends its open tunnels.
// Revoking the token, or taking the port off the token or the
// connection, ends a tunnel that is already open.
func TestRevokeEndsTunnel(t *testing.T) {
	for name, change := range map[string]func(e *env) error{
		"revoke": func(e *env) error { return e.st.RevokeToken("agent") },
		"token port": func(e *env) error {
			_, err := e.st.UpdateToken("agent", func(tok *store.Token) error {
				tok.TunnelPorts = slices.DeleteFunc(tok.TunnelPorts, func(p int) bool { return p == e.port })
				return nil
			})
			return err
		},
		"connection port": func(e *env) error {
			_, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
				c.TunnelPorts = slices.DeleteFunc(c.TunnelPorts, func(p int) bool { return p == e.port })
				return nil
			})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t, live.Limits{IdleTimeout: 200 * time.Millisecond})
			c, err := e.dial(e.secrets["agent"], "web-1", e.port)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			// Keep traffic moving so only the change can end it.
			stop := make(chan struct{})
			defer close(stop)
			go func() {
				for {
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Millisecond):
						if _, err := c.Write([]byte("ping")); err != nil {
							return
						}
					}
				}
			}()
			go func() { _, _ = io.Copy(io.Discard, c) }()
			time.Sleep(100 * time.Millisecond)
			if err := change(e); err != nil {
				t.Fatal(err)
			}
			deadline := time.Now().Add(5 * time.Second)
			for !strings.Contains(e.audit.String(), `"reason":"revoked"`) {
				if time.Now().After(deadline) {
					t.Fatalf("tunnel not ended:\n%s", e.audit)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestListAndEnd(t *testing.T) {
	e := setup(t, live.Limits{})
	if got := e.live.Tunnels(); len(got) != 0 {
		t.Fatalf("List before any tunnel = %v", got)
	}
	c, err := e.dial(e.secrets["agent"], "web-1", e.port)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}

	var info wire.TunnelInfo
	deadline := time.Now().Add(5 * time.Second)
	for {
		if l := e.live.Tunnels(); len(l) == 1 && l[0].Up == 5 && l[0].Down == 5 {
			info = l[0]
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("List = %+v, want one tunnel with 5 bytes each way", e.live.Tunnels())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.HasPrefix(info.ID, tunnel.TunnelPrefix) || info.Kind != access.KindAgent || info.Name != "agent" ||
		info.Connection != "web-1" || info.Port != e.port || info.Opened.IsZero() || info.LastActive.Before(info.Opened) {
		t.Fatalf("info = %+v", info)
	}

	if _, ok := e.live.End(live.Tunnel, "tun_nope", live.ReasonEnded); ok {
		t.Fatal("End of an unknown tunnel reported true")
	}
	if _, ok := e.live.End(live.Tunnel, info.ID, live.ReasonEnded); !ok {
		t.Fatal("End reported false")
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Fatalf("client did not see the tunnel end cleanly: %v", err)
	}
	for !strings.Contains(e.audit.String(), `"reason":"ended_by_owner"`) {
		if time.Now().After(deadline) {
			t.Fatalf("no ended_by_owner close:\n%s", e.audit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(e.audit.String(), `"tunnel":"`+info.ID+`"`) {
		t.Fatalf("audit lacks the tunnel id:\n%s", e.audit)
	}
	if l := e.live.Tunnels(); len(l) != 0 {
		t.Fatalf("List after End = %+v", l)
	}
	if a := e.live.Active(live.Tunnel); len(a) != 0 {
		t.Fatalf("Active after End = %v", a)
	}
}

// withServices gives web-1 a port service on the echo port, a socket
// service and a script service, and a token for each.
func withServices(t *testing.T, e *env) {
	t.Helper()
	var def spec.Definition
	if err := json.Unmarshal([]byte(`{"name":"db_dump","type":"shell","description":"d","stream":true,
		"params":{"type":"object","additionalProperties":false,"required":["db"],"properties":{"db":{"type":"string","enum":["app"]}}},
		"args":["{db}"]}`), &def); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SaveScript(def, []byte("cat canaryscriptbody"), store.ScriptEdit{Mode: store.SaveCreate}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
		c.Vars = map[string]string{"PGPASSWORD": "canarypassword"}
		c.Services = map[string]store.Service{
			"echo":     {Port: e.port, Description: "the echo service"},
			"sock":     {Socket: "/run/canarysocket.sock"},
			"dump_app": {Script: "db_dump", Params: map[string]json.RawMessage{"db": json.RawMessage(`"app"`)}},
		}
		// The echo port is reachable only as a service from here on.
		c.TunnelPorts = []int{6000}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, tok := range []store.Token{
		{Name: "svc", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Services: []string{"echo", "sock", "dump_app"}},
		{Name: "dumponly", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Services: []string{"dump_app"}},
	} {
		_, secret, err := e.st.CreateToken(tok)
		if err != nil {
			t.Fatal(err)
		}
		e.secrets[tok.Name] = secret
	}
	dialEcho := func(ctx context.Context) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", e.port))
	}
	e.tr.SocketFunc = func(ctx context.Context, _ store.Connection, path string) (net.Conn, error) {
		if path != "/run/canarysocket.sock" {
			return nil, transport.ErrTunnel
		}
		return dialEcho(ctx)
	}
	e.tr.StreamFunc = func(ctx context.Context, conn store.Connection, req protocol.Request) (transport.Stream, error) {
		if req.Tool == nil || !req.Tool.Stream || string(req.Params["db"]) != `"app"` || req.Vars["PGPASSWORD"] != "canarypassword" ||
			string(req.Script) != "cat canaryscriptbody" || len(req.Interpreter) == 0 {
			return nil, fmt.Errorf("%w: unexpected request %+v", transport.ErrRunner, req)
		}
		c, err := dialEcho(ctx)
		if err != nil {
			return nil, err
		}
		return fake.ConnStream(c, 3, "pg_dump: canarystderr"), nil
	}
}

func (e *env) dialService(bearer, conn, service string) (net.Conn, error) {
	return client.New(e.srv.URL, "").DialService(context.Background(), bearer, conn, service, nil)
}

func waitAudit(t *testing.T, e *env, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(e.audit.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("audit lacks %s:\n%s", want, e.audit)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestServiceTunnels(t *testing.T) {
	e := setup(t, live.Limits{})
	withServices(t, e)

	// Each kind of service carries bytes, by name.
	for _, name := range []string{"echo", "sock", "dump_app"} {
		c, err := e.dialService(e.secrets["svc"], "web-1", name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		roundTrip(t, c, []byte("select 1;"))
		c.Close()
		waitAudit(t, e, `"service":"`+name+`","tunnel":"tun_`)
	}
	// A script's exit and stderr reach the audit log, not the client.
	waitAudit(t, e, `"exit_code":3,"stderr":"pg_dump: canarystderr"`)

	// A port service opens its port by number too, for clients that
	// only know ports; a token without the service gets neither.
	c, err := e.dial(e.secrets["svc"], "web-1", e.port)
	if err != nil {
		t.Fatalf("port of a port service: %v", err)
	}
	roundTrip(t, c, []byte("x"))
	c.Close()
	for what, err := range map[string]error{
		"service not on the token":      func() error { _, err := e.dialService(e.secrets["dumponly"], "web-1", "echo"); return err }(),
		"port behind an unlisted":       func() error { _, err := e.dial(e.secrets["dumponly"], "web-1", e.port); return err }(),
		"service not on the connection": func() error { _, err := e.dialService(e.secrets["svc"], "web-1", "mail"); return err }(),
		"connection out of scope":       func() error { _, err := e.dialService(e.secrets["svc"], "web-2", "echo"); return err }(),
		"token with only ports":         func() error { _, err := e.dialService(e.secrets["agent"], "web-1", "echo"); return err }(),
	} {
		ce := apiErr(t, err)
		if ce.Code != tunnel.CodeNotAllowed || strings.Contains(ce.Message, "canary") {
			t.Errorf("%s: %d %s %q", what, ce.Status, ce.Code, ce.Message)
		}
	}
	// Both a service and a port is a bad request.
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+"/tunnel/web-1?service=echo&port=1", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", wire.TunnelProtocol)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("service and port together: %d", resp.StatusCode)
	}

	// The owner's grant is for one service.
	owner, _ := e.st.GetToken("owner")
	secret, g, err := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Service: "dump_app", Port: 0, Expires: time.Now().Add(time.Hour)})
	if err != nil || g.Service != "dump_app" {
		t.Fatalf("grant = %+v, %v", g, err)
	}
	c, err = e.dialService(secret, "web-1", "dump_app")
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, c, []byte("x"))
	c.Close()
	if _, err := e.dialService(secret, "web-1", "echo"); apiErr(t, err).Code != tunnel.CodeNotAllowed {
		t.Fatalf("grant used for another service: %v", err)
	}
	if _, err := e.dial(secret, "web-1", 6000); apiErr(t, err).Code != tunnel.CodeNotAllowed {
		t.Fatalf("service grant used for a port: %v", err)
	}
}

func TestServiceChangeEndsTunnel(t *testing.T) {
	e := setup(t, live.Limits{IdleTimeout: 200 * time.Millisecond})
	withServices(t, e)
	c, err := e.dialService(e.secrets["svc"], "web-1", "echo")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	infos := e.live.Tunnels()
	if len(infos) != 1 || infos[0].Service != "echo" || infos[0].ServiceKind != store.ServicePort || infos[0].Port != e.port {
		t.Fatalf("list = %+v", infos)
	}
	// Pointing the service somewhere else ends tunnels opened to the old place.
	if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
		c.Services["echo"] = store.Service{Port: 6001}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("read after the service moved: %v", err)
	}
	waitAudit(t, e, `"reason":"revoked"`)
}

func TestServiceErrorsAreNeutral(t *testing.T) {
	e := setup(t, live.Limits{})
	withServices(t, e)
	e.tr.StreamFunc = func(context.Context, store.Connection, protocol.Request) (transport.Stream, error) {
		return nil, fmt.Errorf("%w: stream refused: interpreter /opt/canaryinterp of db_dump", transport.ErrRunner)
	}
	e.tr.SocketFunc = nil
	for _, name := range []string{"dump_app", "sock"} {
		_, err := e.dialService(e.secrets["svc"], "web-1", name)
		ce := apiErr(t, err)
		if ce.Status != http.StatusServiceUnavailable || ce.Message != transport.Neutral {
			t.Errorf("%s: %d %q", name, ce.Status, ce.Message)
		}
	}
	// The owner is told why.
	owner, _ := e.st.GetToken("owner")
	secret, _, _ := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Service: "dump_app", Port: 0, Expires: time.Now().Add(time.Hour)})
	_, err := e.dialService(secret, "web-1", "dump_app")
	if ce := apiErr(t, err); !strings.Contains(ce.Message, "canaryinterp") {
		t.Errorf("owner message = %q", ce.Message)
	}
}

// A tunnel says which way it came in and which command it belongs to: an
// agent's by what its CLI claims (bounded), an owner's by its grant.
func TestTunnelSessionAndEntry(t *testing.T) {
	e := setup(t, live.Limits{})
	meta := func(session, entry string) http.Header {
		return http.Header{wire.TunnelSessionHeader: {session}, wire.TunnelEntryHeader: {entry}}
	}
	one := func() wire.TunnelInfo {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			if l := e.live.Tunnels(); len(l) == 1 {
				return l[0]
			}
			if time.Now().After(deadline) {
				t.Fatalf("List = %+v, want one tunnel", e.live.Tunnels())
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	gone := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(e.live.Tunnels()) != 0 {
			if time.Now().After(deadline) {
				t.Fatal("tunnel still listed")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	cl := client.New(e.srv.URL, "")

	c, err := cl.DialTunnel(context.Background(), e.secrets["agent"], "web-1", e.port, meta("0123456789abcdef", "listen 127.0.0.1:15432"))
	if err != nil {
		t.Fatal(err)
	}
	if i := one(); i.Via != audit.ViaAPI || i.Parent != "cli_0123456789abcdef" || i.Entry != "listen 127.0.0.1:15432" {
		t.Fatalf("agent info = %+v", i)
	}
	c.Close()
	gone()

	// Claims of the wrong shape are dropped, not shown.
	c, err = cl.DialTunnel(context.Background(), e.secrets["agent"], "web-1", e.port, meta("<b>x</b>", "listen "+strings.Repeat("9", 200)))
	if err != nil {
		t.Fatal(err)
	}
	if i := one(); i.Parent != "" || i.Entry != "" || i.Via != audit.ViaAPI {
		t.Fatalf("bad claims kept: %+v", i)
	}
	c.Close()
	gone()

	// An owner's tunnel belongs to its grant, whatever the headers say.
	owner, err := e.st.GetToken("owner")
	if err != nil {
		t.Fatal(err)
	}
	secret, g, err := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: e.port, Entry: "stdio", Expires: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if l := e.auth.Grants.List(); len(l) != 1 || l[0].Entry != "stdio" {
		t.Fatalf("grant entry = %+v", l)
	}
	c, err = cl.DialTunnel(context.Background(), secret, "web-1", e.port, meta("ffffffffffffffff", "listen 127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	if i := one(); i.Parent != g.ID || i.Entry != "stdio" || i.Kind != access.KindOwner {
		t.Fatalf("owner info = %+v", i)
	}
	c.Close()
	gone()
	waitAudit(t, e, `"actor_kind":"owner","via":"api"`)
}

// A service's own limits replace airlockd's, and a grant's expiry still
// ends its tunnel first.
func TestServiceLimits(t *testing.T) {
	e := setup(t, live.Limits{IdleTimeout: 100 * time.Millisecond})
	withServices(t, e)
	setLimits := func(idle, max time.Duration) {
		t.Helper()
		if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
			s := c.Services["echo"]
			s.IdleTimeout, s.MaxDuration = spec.Duration(idle), spec.Duration(max)
			c.Services["echo"] = s
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	ended := func(c net.Conn) time.Duration {
		t.Helper()
		start := time.Now()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.ReadAll(c); err != nil {
			t.Fatalf("read: %v", err)
		}
		return time.Since(start)
	}

	// Silent for 400ms, past airlockd's 100ms, but within the service's 5s.
	setLimits(5*time.Second, 0)
	c, err := e.dialService(e.secrets["svc"], "web-1", "echo")
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	roundTrip(t, c, []byte("still here"))
	c.Close()
	waitAudit(t, e, `"bytes_up":10,"bytes_down":13,`)

	// The service's max_duration ends a tunnel that is not idle.
	setLimits(5*time.Second, 300*time.Millisecond)
	c, err = e.dialService(e.secrets["svc"], "web-1", "echo")
	if err != nil {
		t.Fatal(err)
	}
	if d := ended(c); d > 3*time.Second {
		t.Fatalf("max_duration ended the tunnel after %v", d)
	}
	c.Close()
	waitAudit(t, e, `"reason":"max_duration"`)

	// A grant that expires before the service's limit ends the tunnel then.
	setLimits(time.Hour, time.Hour)
	owner, _ := e.st.GetToken("owner")
	secret, _, err := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Service: "echo", Port: e.port, Expires: time.Now().Add(400 * time.Millisecond)})
	if err != nil {
		t.Fatal(err)
	}
	c, err = e.dialService(secret, "web-1", "echo")
	if err != nil {
		t.Fatal(err)
	}
	if d := ended(c); d > 3*time.Second {
		t.Fatalf("the grant's expiry ended the tunnel after %v", d)
	}
	c.Close()
	for deadline := time.Now().Add(5 * time.Second); strings.Count(e.audit.String(), `"reason":"max_duration"`) != 2; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("want two max_duration endings:\n%s", e.audit)
		}
	}
}
