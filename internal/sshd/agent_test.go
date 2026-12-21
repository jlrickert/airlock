package sshd

import (
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// agentKey registers a new key bound to a new agent token and returns it.
func (e *env) agentKey(t *testing.T, tok store.Token) ssh.Signer {
	t.Helper()
	tok.Kind = store.TokenAgent
	if _, _, err := e.st.CreateToken(tok); err != nil {
		t.Fatal(err)
	}
	signer := newSigner(t)
	if _, err := e.st.AddSSHKey("key-"+tok.Name, string(ssh.MarshalAuthorizedKey(signer.PublicKey())), tok.Name); err != nil {
		t.Fatal(err)
	}
	return signer
}

// TestAgentKeyHeldToToken: a key bound to an agent token does what the
// token allows and nothing else, unlike the owner's key, which reaches
// whatever the connection offers.
func TestAgentKeyHeldToToken(t *testing.T) {
	e := setup(t)
	// Tunnels to one port of web-1; no shell anywhere.
	tun := e.agentKey(t, store.Token{Name: "tun", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}, TunnelPorts: []int{e.port}})
	c, err := e.login("web-1", tun)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	if err != nil {
		t.Fatalf("the token's port: %v", err)
	}
	// The connection lists 6000 too; the token does not.
	var oe *ssh.OpenChannelError
	if _, err := c.Dial("tcp", "localhost:6000"); !errors.As(err, &oe) || oe.Reason != ssh.Prohibited {
		t.Errorf("a port outside the token: %v", err)
	}

	// Narrowing the token ends the open tunnel and the session.
	if _, err := e.st.UpdateToken("tun", func(tk *store.Token) error { tk.TunnelPorts = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return strings.Contains(e.audit.String(), `"msg":"tunnel_close"`) })
	fc.Close()

	// A token on web-1 only; web-4 lists the same port, outside it.
	if _, err := e.st.CreateConnection(store.Connection{Name: "web-4", Host: "10.0.0.4", User: "deploy", Credential: "key", TunnelPorts: []int{e.port}}); err != nil {
		t.Fatal(err)
	}
	fwd := e.agentKey(t, store.Token{Name: "fwd", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}, TunnelPorts: []int{e.port}})
	c1, err := e.login("web-1", fwd)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	if c4, err := e.login("web-4", fwd); err == nil {
		c4.Close()
		t.Error("the key logged in to a connection outside its token")
	}
	// The login is the token's, by its key.
	if !e.audited(audit.SSHLogin, `"actor":"fwd"`, `"actor_kind":"agent"`, `"key":"key-fwd"`) {
		t.Errorf("no login record:\n%s", e.audit)
	}

	// Revoking the token removes its keys and ends the session.
	if err := e.st.RevokeToken("fwd"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.FindSSHKey(fwd.PublicKey()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the key outlived its token: %v", err)
	}
	eventually(t, func() bool { return e.audited(audit.SSHLogout, `"actor":"fwd"`, `"reason":"revoked"`) })
	if c1, err := e.login("web-1", fwd); err == nil {
		c1.Close()
		t.Error("logged in after the token was revoked")
	}
}

// TestAgentKeyTokenRules: only agent tokens can hold a key, and the
// token's addresses apply.
func TestAgentKeyTokenRules(t *testing.T) {
	e := setup(t)
	pub := string(ssh.MarshalAuthorizedKey(newSigner(t).PublicKey()))
	if _, err := e.st.AddSSHKey("x", pub, "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a missing token: %v", err)
	}
	away := e.agentKey(t, store.Token{Name: "away", Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}, TunnelPorts: []int{e.port}, CIDRs: []string{"192.0.2.0/24"}})
	if c, err := e.login("web-1", away); err == nil {
		c.Close()
		t.Error("logged in from outside the token's addresses")
	}
}

// TestAgentKeyShell: a key gets a shell only if its token has shell, and
// taking the shell switch away ends the shell.
func TestAgentKeyShell(t *testing.T) {
	e := setup(t)
	// web-3 only offers a shell, and this token has none: no login.
	tun := e.agentKey(t, store.Token{Name: "tun", Connections: store.Scope{Names: []string{"web-3"}}, Tools: store.Scope{All: true}, TunnelPorts: []int{e.port}})
	if c3, err := e.login("web-3", tun); err == nil {
		c3.Close()
		t.Error("a token without shell logged in to a shell-only connection")
	}

	// A token with shell on web-3 only.
	sh := e.agentKey(t, store.Token{Name: "sh", Connections: store.Scope{Names: []string{"web-3"}}, Tools: store.Scope{All: true}, Shell: true})
	c3, err := e.login("web-3", sh)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	s, err := c3.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, _ := s.Output("id")
	if !strings.Contains(string(out), "ran: id") {
		t.Errorf("command with a shell token: %q", out)
	}

	s, err = c3.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return e.audited(audit.ShellOpen, `"mode":"shell"`) })
	if _, err := e.st.UpdateToken("sh", func(tk *store.Token) error { tk.Shell = false; return nil }); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the shell went on after the token lost shell")
	}
	// The shell says why it ended, and so does the login: with shells
	// gone, web-3 has nothing left for this key.
	eventually(t, func() bool {
		return e.audited(audit.ShellClose, `"reason":"revoked"`) &&
			e.audited(audit.SSHLogout, `"reason":"revoked"`, `"detail":"token has nothing it may use on this connection"`)
	})
	// The login itself is refused now: web-3 has nothing else for it.
	if c, err := e.login("web-3", sh); err == nil {
		c.Close()
		t.Error("logged in for a shell the token no longer has")
	}
}
