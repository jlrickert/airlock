package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

// tunnelParts are the tunnel service and the owner's grants behind a
// tunnelServer.
type tunnelParts struct {
	*tunnel.Service
	Grants *access.Grants
	Live   *live.Registry
}

// tunnelServer is an API plus /tunnel whose transport reaches a local
// echo service (echo until EOF, then "|n"). It returns the service port,
// which web-1 lists as a tunnel port.
func tunnelServer(t *testing.T, h *harness, q *approval.Queue) (*tunnelParts, int) {
	t.Helper()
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
	port := ln.Addr().(*net.TCPAddr).Port
	h.ok("credential create key --type ssh_key", "")
	h.ok(fmt.Sprintf("connection create web-1 --host 10.0.0.1 --user deploy --credential key --host-key-fingerprint %s --tunnel-port %d", h.fp, port), "")

	tr := &fake.Transport{TunnelFunc: func(ctx context.Context, _ store.Connection, p int) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(p))
	}}
	auth := access.New(h.st, nil)
	reg := live.New(live.Config{Store: h.st, Grants: auth.Grants})
	t.Cleanup(func() { _ = reg.Close(context.Background()) })
	svc := &tunnelParts{Service: tunnel.New(tunnel.Config{Store: h.st, Transport: tr, Access: auth, Live: reg}), Grants: auth.Grants, Live: reg}
	apiSrv := &api.Server{Owner: &owner.Service{Store: h.st, Access: auth, Live: reg, Tunnels: svc.Service}}
	if q != nil {
		apiSrv.Approvals, apiSrv.WebURL = q, "https://gui.example.com"
	}
	mux := http.NewServeMux()
	mux.Handle(wire.Prefix+"/", apiSrv.Handler())
	mux.Handle(wire.TunnelPath, svc.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	h.ok("login --server "+srv.URL+" --token-stdin", h.owner+"\n")
	h.url = srv.URL
	return svc, port
}

func TestTunnelStdio(t *testing.T) {
	h := newHarness(t)
	svc, port := tunnelServer(t, h, nil)

	// As the owner: a grant, used, then dropped on exit.
	out := h.ok(fmt.Sprintf("tunnel open web-1 --port %d --stdio", port), "select 1;")
	if out != "select 1;|9" {
		t.Fatalf("stdio tunnel returned %q", out)
	}
	if g := svc.Grants.List(); len(g) != 0 {
		t.Fatalf("grant left behind: %+v", g)
	}
	h.fails(fmt.Sprintf("tunnel open web-1 --port %d --stdio", port+1), "", ExitError, "not one of web-1's tunnel ports")

	// As an agent saved token: the token must list the port.
	out = h.ok(fmt.Sprintf("token create agent --connection web-1 --tunnel-port %d --json", port), "")
	var created wire.TokenCreated
	if err := json.Unmarshal([]byte(out), &created); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(created.Token.TunnelPorts) != fmt.Sprintf("[%d]", port) {
		t.Fatalf("token tunnel ports = %v", created.Token.TunnelPorts)
	}
	h.ok("token save ci --token-stdin --server "+h.url, created.Secret+"\n")
	if out := h.ok(fmt.Sprintf("tunnel open web-1 --port %d --stdio --token-name ci", port), "ping"); out != "ping|4" {
		t.Fatalf("saved token tunnel returned %q", out)
	}
	h.ok(fmt.Sprintf("token update agent --remove-tunnel-port %d", port), "")
	h.fails(fmt.Sprintf("tunnel open web-1 --port %d --stdio --token-name ci", port), "", ExitError, "may not open that tunnel")
	if show := h.ok("token show agent", ""); !strings.Contains(show, "tunnels:     -") {
		t.Fatalf("token show:\n%s", show)
	}

	h.fails("tunnel open web-1 --port 5432 --listen 0.0.0.0:5432", "", ExitUsage, "loopback")
	h.fails("tunnel open web-1 --port 5432 --stdio --listen 127.0.0.1:1", "", ExitUsage, "exclusive")
}

func TestTunnelApprovedOnce(t *testing.T) {
	h := newHarness(t)
	if err := h.st.AddPasskey(store.Passkey{ID: "pk", Name: "laptop", Credential: json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	q := &approval.Queue{}
	_, port := tunnelServer(t, h, q)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			for _, c := range q.Pending() {
				_, _ = q.Approve(c.ID)
			}
		}
	}()
	code, out, errs := h.run(fmt.Sprintf("tunnel open web-1 --port %d --stdio", port), "abc")
	if code != 0 || out != "abc|3" {
		t.Fatalf("exit %d, out %q\n%s", code, out, errs)
	}
	if !strings.Contains(errs, "https://gui.example.com/approvals/") {
		t.Fatalf("no approval link:\n%s", errs)
	}
}

// Listen mode: each local connection is its own tunnel; Ctrl-C stops it.
func TestTunnelListen(t *testing.T) {
	h := newHarness(t)
	svc, port := tunnelServer(t, h, nil)

	env := toolkit.NewTestEnv("", h.config, "tester")
	_ = env.Set("XDG_CONFIG_HOME", h.config)
	rt, err := toolkit.NewRuntime(toolkit.WithRuntimeEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &App{Version: "test", RT: rt, In: strings.NewReader(""), Out: pw, Err: io.Discard}
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, a, []string{"tunnel", "open", "web-1", "--port", strconv.Itoa(port)})
		_ = pw.Close()
	}()
	line, err := bufio.NewReader(pr).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr := strings.TrimSpace(line)
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("listening on %q", addr)
	}

	for i := range 3 {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		msg := strings.Repeat("x", 1+i*100000)
		go func() {
			_, _ = io.WriteString(c, msg)
			_ = c.(*net.TCPConn).CloseWrite()
		}()
		got, _ := io.ReadAll(c)
		c.Close()
		if want := fmt.Sprintf("%s|%d", msg, len(msg)); string(got) != want {
			t.Fatalf("connection %d: got %d bytes, want %d", i, len(got), len(want))
		}
	}
	// The gateway is told where the command listens: on its grant while
	// idle, and on each connection through it.
	g := svc.Grants.List()
	if len(g) != 1 || g[0].Entry != "listen "+addr {
		t.Fatalf("grant entry: %+v, want listen %s", g, addr)
	}
	// A connection still open when interrupted is closed.
	held, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if _, err := held.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(svc.Live.Tunnels()) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("open tunnels: %+v", svc.Live.Tunnels())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if i := svc.Live.Tunnels()[0]; i.Via != audit.ViaAPI || i.Parent != g[0].ID || i.Entry != "listen "+addr {
		t.Fatalf("tunnel info: %+v", i)
	}
	if out := h.ok("tunnel list", ""); !strings.Contains(out, "VIA") || !strings.Contains(out, "ENTRY") || strings.Count(out, "listen "+addr) != 2 {
		t.Fatalf("tunnel list:\n%s", out)
	}
	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel open did not stop")
	}
	if g := svc.Grants.List(); len(g) != 0 {
		t.Fatalf("grant left behind: %+v", g)
	}
}

func TestSSHKeyCommands(t *testing.T) {
	h := newHarness(t)
	pub := h.file("id.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGhs3Kp2X7lCDsKkxFHw1dVb9Zl7y7mTn6d7V2r4wJ3m me@laptop\n")
	if _, errs := h.okErr("sshkey create laptop --file " + pub); !strings.Contains(errs, "created ssh key laptop (SHA256:") {
		t.Fatalf("add: %s", errs)
	}
	if out := h.ok("sshkey list", ""); !strings.Contains(out, "laptop") || !strings.Contains(out, "me@laptop") {
		t.Fatalf("list:\n%s", out)
	}
	h.fails("sshkey create other --file "+pub, "", ExitError, "already exists")
	h.fails("sshkey create bad --file "+h.file("bad.pub", "not a key"), "", ExitError, "not an OpenSSH public key")
	// A key for an agent is bound to its token and leaves with it.
	h.ok("token create bot --connection web-1 --all-tools --tunnel-port 5432", "")
	k2, _ := sshkey.Generate("bot@vm")
	pub2 := h.file("bot.pub", k2.Public)
	if _, errs := h.okErr("sshkey create bot-key --file " + pub2 + " --token bot"); !strings.Contains(errs, "held to agent token bot") {
		t.Fatalf("bound add: %s", errs)
	}
	if out := h.ok("sshkey list", ""); !strings.Contains(out, "token bot") || !strings.Contains(out, "owner") {
		t.Fatalf("list:\n%s", out)
	}
	k3, _ := sshkey.Generate("")
	h.fails("sshkey create nobody --file "+h.file("n.pub", k3.Public)+" --token nope", "", ExitNotFound, "nope")
	h.ok("token revoke bot", "")
	if out := h.ok("sshkey list", ""); strings.Contains(out, "bot-key") {
		t.Fatalf("the key outlived its token:\n%s", out)
	}
	h.ok("sshkey delete laptop", "")
	h.fails("sshkey delete laptop", "", ExitNotFound, "not found")
}

func TestTunnelListCloseRevoke(t *testing.T) {
	h := newHarness(t)
	svc, port := tunnelServer(t, h, nil)
	conn, err := h.st.GetConnection("web-1")
	if err != nil {
		t.Fatal(err)
	}
	tun, err := svc.Open(context.Background(), access.Principal{Actor: audit.Actor{Kind: access.KindAgent, Name: "laptop", Addr: "192.0.2.7"}}, conn, tunnel.Request{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	client, server := net.Pipe()
	defer client.Close()
	done := make(chan tunnel.Stats, 1)
	go func() { done <- tun.Serve(server) }()
	owner, _ := h.st.GetToken("owner")
	_, g, err := svc.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: port, Expires: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}

	out := h.ok("tunnel list", "")
	for _, want := range []string{tun.ID(), "agent:laptop", "192.0.2.7", fmt.Sprintf("web-1:%d", port), g.ID, "limits: 16 per connection"} {
		if !strings.Contains(out, want) {
			t.Fatalf("tunnel list lacks %q:\n%s", want, out)
		}
	}
	var st wire.TunnelStatus
	if err := json.Unmarshal([]byte(h.ok("tunnel list --json", "")), &st); err != nil || len(st.Tunnels) != 1 || len(st.Grants) != 1 {
		t.Fatalf("--json: %v %+v", err, st)
	}

	if code, _, _ := h.run("tunnel end nope", ""); code != 2 {
		t.Fatalf("bad id: exit %d, want 2", code)
	}
	h.ok("tunnel end "+tun.ID(), "")
	select {
	case s := <-done:
		if s.Reason != live.ReasonEnded {
			t.Fatalf("reason %q", s.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("tunnel not ended")
	}
	if code, _, _ := h.run("tunnel end "+tun.ID(), ""); code != 4 {
		t.Fatalf("closing twice: exit %d, want 4", code)
	}
	h.ok("tunnel revoke "+g.ID, "")
	if got := svc.Grants.List(); len(got) != 0 {
		t.Fatalf("grants after revoke: %+v", got)
	}
	if out := h.ok("tunnel list", ""); !strings.Contains(out, "no open tunnels") {
		t.Fatalf("after close:\n%s", out)
	}
}

// closeBuffer is a stdout the stdio tunnel can close.
type closeBuffer struct {
	mu     sync.Mutex
	b      bytes.Buffer
	closed bool
}

func (c *closeBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.b.Write(p)
}

func (c *closeBuffer) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	return nil
}

// A server that stops sending first still gets the whole upload.
func TestTunnelStdioServerClosesFirst(t *testing.T) {
	h := newHarness(t)
	tunnelServer(t, h, nil)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan int64, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "ready")
		_ = c.(*net.TCPConn).CloseWrite()
		n, _ := io.Copy(io.Discard, c)
		got <- n
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	h.ok(fmt.Sprintf("connection update web-1 --add-tunnel-port %d", port), "")

	// The upload is still being written after the server's reply ended.
	pr, pw := io.Pipe()
	go func() {
		chunk := bytes.Repeat([]byte("x"), 64<<10)
		for range 32 {
			time.Sleep(5 * time.Millisecond)
			if _, err := pw.Write(chunk); err != nil {
				return
			}
		}
		_ = pw.Close()
	}()
	env := toolkit.NewTestEnv("", h.config, "tester")
	_ = env.Set("XDG_CONFIG_HOME", h.config)
	rt, err := toolkit.NewRuntime(toolkit.WithRuntimeEnv(env))
	if err != nil {
		t.Fatal(err)
	}
	out, errb := &closeBuffer{}, &bytes.Buffer{}
	a := &App{Version: "test", RT: rt, In: pr, Out: out, Err: errb}
	if code := Run(context.Background(), a, []string{"tunnel", "open", "web-1", "--port", strconv.Itoa(port), "--stdio"}); code != 0 {
		t.Fatalf("exit %d\n%s", code, errb)
	}
	if out.b.String() != "ready" || !out.closed {
		t.Fatalf("out %q, closed %v", out.b.String(), out.closed)
	}
	select {
	case n := <-got:
		if n != 32*64<<10 {
			t.Fatalf("server got %d bytes", n)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upload never finished")
	}
}
