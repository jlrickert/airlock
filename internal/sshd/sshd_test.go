package sshd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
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

// count is how many audit records of a type have every one of the given
// parts, each a piece of its JSON such as `"reason":"revoked"`.
func (e *env) count(typ string, parts ...string) int {
	n := 0
records:
	for line := range strings.Lines(e.audit.String()) {
		if !strings.Contains(line, `"msg":"`+typ+`"`) {
			continue
		}
		for _, p := range parts {
			if !strings.Contains(line, p) {
				continue records
			}
		}
		n++
	}
	return n
}

// audited reports whether there is such a record.
func (e *env) audited(typ string, parts ...string) bool { return e.count(typ, parts...) > 0 }

type env struct {
	auth   *access.Authority
	live   *live.Registry
	st     *store.Store
	srv    *Server
	addr   string
	port   int // the echo service; web-1 lists it
	signer ssh.Signer
	audit  *syncBuf
	dials  []string
	mu     sync.Mutex
	rec    *recording.Store
	reqs   []transport.SessionRequest
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func setup(t *testing.T, cidrs ...netip.Prefix) *env {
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
	e := &env{st: st, port: ln.Addr().(*net.TCPAddr).Port, signer: newSigner(t), audit: &syncBuf{}}
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "canaryhost-7f3a.internal", User: "deploy", Credential: "key", TunnelPorts: []int{e.port, 6000}},
		{Name: "web-2", Host: "10.0.0.2", User: "deploy", Credential: "key"},
		{Name: "web-3", Host: "10.0.0.3", User: "deploy", Credential: "key", AllowShell: true},
	} {
		if _, err := st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.AddSSHKey("laptop", string(ssh.MarshalAuthorizedKey(e.signer.PublicKey())), ""); err != nil {
		t.Fatal(err)
	}
	tr := &fake.Transport{SessionFunc: e.fakeSession, TunnelFunc: func(ctx context.Context, conn store.Connection, port int) (net.Conn, error) {
		e.mu.Lock()
		e.dials = append(e.dials, fmt.Sprintf("%s:%d", conn.Name, port))
		e.mu.Unlock()
		if port == 6000 {
			return nil, fmt.Errorf("%w: nothing listening", transport.ErrTunnel)
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
	}}
	events := audit.NewLog(slog.NewJSONHandler(e.audit, nil))
	// The authority tells the time as the endpoint does, and the registry
	// checks often, so a test can run a certificate out.
	e.auth = access.New(st, events)
	e.auth.Now = func() time.Time { return e.srv.now() }
	e.live = live.New(live.Config{Store: st, Every: 50 * time.Millisecond})
	t.Cleanup(func() { _ = e.live.Close(context.Background()) })
	tuns := tunnel.New(tunnel.Config{Store: st, Transport: tr, Access: e.auth, Live: e.live, Audit: events})
	e.rec = &recording.Store{Dir: filepath.Join(t.TempDir(), "recordings")}
	shells := shell.New(shell.Config{Store: st, Transport: tr, Access: e.auth, Live: e.live, Audit: events, Recordings: e.rec})
	e.srv = New(Config{Store: st, Access: e.auth, Live: e.live, Tunnels: tuns, Shells: shells, HostKey: newSigner(t), Audit: events,
		AllowedCIDRs: cidrs, Limit: passwd.NewLimiter(nil)})
	sl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.srv.Serve(sl) }()
	t.Cleanup(func() { sl.Close(); e.srv.Close() })
	e.addr = sl.Addr().String()
	return e
}

func (e *env) login(user string, key ssh.Signer) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.FixedHostKey(e.srv.cfg.HostKey.PublicKey()),
		Timeout:         5 * time.Second,
	})
}

func TestForward(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, host := range []string{"localhost", "127.0.0.1"} {
		fc, err := c.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(e.port)))
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		payload := bytes.Repeat([]byte("dump"), 1<<20)
		go func() {
			_, _ = fc.Write(payload)
			_ = fc.(wire.CloseWriter).CloseWrite()
		}()
		got, err := io.ReadAll(fc)
		if err != nil {
			t.Fatal(err)
		}
		if want := append(append([]byte{}, payload...), fmt.Sprintf("|%d", len(payload))...); !bytes.Equal(got, want) {
			t.Fatalf("got %d bytes, want %d", len(got), len(want))
		}
		fc.Close()
	}
	eventually(t, func() bool { return e.count(audit.TunnelClose) == 2 })
	if !e.audited(audit.SSHLogin, `"ok":true`, `"actor":"laptop"`, `"actor_kind":"sshkey"`, `"via":"ssh"`, `"key":"laptop"`, `"target":"web-1"`) {
		t.Errorf("no login record:\n%s", e.audit)
	}
	// A tunnel's records name the login it came through.
	if !e.audited(audit.TunnelClose, `"actor":"laptop"`, `"login":"ssh_`, `"target":"web-1"`, `"bytes_up":4194304`) {
		t.Errorf("no close record:\n%s", e.audit)
	}
}

func TestRefused(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	for _, dest := range []string{
		fmt.Sprintf("10.0.0.9:%d", e.port), // not loopback
		"127.0.0.1:7000",                   // not a tunnel port
		fmt.Sprintf("[::2]:%d", e.port),
	} {
		var oe *ssh.OpenChannelError
		if _, err := c.Dial("tcp", dest); !errors.As(err, &oe) || oe.Reason != ssh.Prohibited {
			t.Errorf("%s: err = %v, want prohibited", dest, err)
		}
	}
	// The server refusing the port is reported, with the reason.
	var oe *ssh.OpenChannelError
	if _, err := c.Dial("tcp", "127.0.0.1:6000"); !errors.As(err, &oe) || oe.Reason != ssh.ConnectionFailed || !strings.Contains(oe.Message, "listening") {
		t.Errorf("closed port: %v", err)
	}

	// No shell, exec or subsystem: session channels are refused.
	if _, err := c.NewSession(); err == nil {
		t.Error("session channel opened")
	}
	// No remote forwarding.
	if _, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Error("remote forward accepted")
	}
	e.mu.Lock()
	dials := e.dials
	e.mu.Unlock()
	if len(dials) != 1 || dials[0] != "web-1:6000" {
		t.Fatalf("transport dials = %v, want only the listed port", dials)
	}

	// Unknown key, unknown user, and a connection without tunnel ports.
	if _, err := e.login("web-1", newSigner(t)); err == nil {
		t.Error("unregistered key logged in")
	}
	for _, user := range []string{"nope", "web-2"} {
		if _, err := e.login(user, e.signer); err == nil {
			t.Errorf("user %s logged in", user)
		}
	}
}

func TestDeletedKeyEndsTunnels(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	if err := e.st.DeleteSSHKey("laptop"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("deleted key logged in")
	}
	// The open session cannot start another tunnel…
	if nc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port))); err == nil {
		nc.Close()
		t.Fatal("a removed key opened a new tunnel")
	}
	// …and is closed at the next check.
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session outlived its key")
	}
	eventually(t, func() bool {
		return e.audited(audit.SSHLogout, `"actor":"laptop"`, `"reason":"revoked"`, `"detail":"key removed"`)
	})
}

// Taking a port off the connection ends tunnels to it.
func TestRemovedPortEndsTunnel(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	if _, err := e.st.UpdateConnection("web-1", func(conn *store.Connection) error {
		conn.TunnelPorts = []int{6000}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(e.audit.String(), `"reason":"revoked"`) {
		if time.Now().After(deadline) {
			t.Fatalf("tunnel not ended:\n%s", e.audit)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Logins in progress are bounded per address, so parallel guesses cannot
// all start before the first failure is counted.
func TestHandshakesBounded(t *testing.T) {
	e := setup(t)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range maxHandshakesPerAddr {
		nc, err := net.Dial("tcp", e.addr)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, nc)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		e.srv.mu.Lock()
		n := e.srv.shakes
		e.srv.mu.Unlock()
		if n == maxHandshakesPerAddr {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d handshakes in progress", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("logged in past the handshake bound")
	}
	for _, c := range held {
		c.Close()
	}
	held = nil
	deadline = time.Now().Add(5 * time.Second)
	for {
		c, err := e.login("web-1", e.signer)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slots not freed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestLimitsAndCIDRs(t *testing.T) {
	e := setup(t, netip.MustParsePrefix("10.0.0.0/8"))
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("address outside allowed_cidrs logged in")
	}

	e = setup(t)
	bad := newSigner(t)
	for range 5 {
		_, _ = e.login("web-1", bad)
	}
	// The client gives up before the server has finished with its side of
	// the handshake: wait until all five failures are counted.
	deadline := time.Now().Add(5 * time.Second)
	for e.count(audit.SSHLogin, `"ok":false`) < 5 {
		if time.Now().After(deadline) {
			t.Fatalf("failures not counted:\n%s", e.audit)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Locked out now, even with the right key.
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("login allowed after repeated failures")
	}
}

func TestHostKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "ssh_host_ed25519_key")
	a, err := HostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := HostKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a.PublicKey().Marshal(), b.PublicKey().Marshal()) || a.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatal("host key not kept")
	}
}

func eventually(t *testing.T, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
