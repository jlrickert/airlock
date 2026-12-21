package tunnel_test

import (
	"bytes"
	"context"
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
