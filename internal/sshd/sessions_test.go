package sshd

import (
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/wire"
)

// TestSessions: a login is listed while it is idle, its tunnels name it,
// it goes when the client leaves, and the owner can end it.
func TestSessions(t *testing.T) {
	e := setup(t)
	if got := e.live.Logins(); len(got) != 0 {
		t.Fatalf("sessions before any login: %+v", got)
	}
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Idle: nothing forwarded yet.
	eventually(t, func() bool { return len(e.live.Logins()) == 1 })
	s := e.live.Logins()[0]
	if !strings.HasPrefix(s.ID, "ssh_") || s.Kind != access.KindSSHKey || s.Name != "laptop" || s.Connection != "web-1" ||
		s.Addr != "127.0.0.1" || !strings.HasPrefix(s.Client, "Go") || s.Since.IsZero() || s.Shells != 0 {
		t.Fatalf("session = %+v", s)
	}
	if len(e.live.Tunnels()) != 0 {
		t.Fatalf("tunnels while idle: %+v", e.live.Tunnels())
	}

	fc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	if err != nil {
		t.Fatal(err)
	}
	defer fc.Close()
	eventually(t, func() bool { return len(e.live.Tunnels()) == 1 })
	if i := e.live.Tunnels()[0]; i.Via != audit.ViaSSH || i.Parent != s.ID || i.Entry != wire.EntryStdio {
		t.Fatalf("tunnel info = %+v", i)
	}
	eventually(t, func() bool { return e.audited(audit.SSHLogin, `"login":"`+s.ID+`"`, `"client":"Go"`) })

	// A second login is its own session; leaving removes it.
	c2, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return len(e.live.Logins()) == 2 })
	c2.Close()
	eventually(t, func() bool { return len(e.live.Logins()) == 1 })
	// A login that simply ends is recorded too.
	eventually(t, func() bool { return e.audited(audit.SSHLogout, `"reason":"closed"`) })

	// Ending it closes the login and its tunnel.
	if _, ok := e.live.End(live.Login, "ssh_nope", live.ReasonEnded); ok {
		t.Fatal("End of an unknown session reported true")
	}
	if _, ok := e.live.End(live.Login, s.ID, live.ReasonEnded); !ok {
		t.Fatal("End reported false")
	}
	if _, err := io.ReadAll(fc); err != nil && !strings.Contains(err.Error(), "EOF") && !strings.Contains(err.Error(), "closed") {
		t.Logf("forwarded connection ended with: %v", err)
	}
	if err := c.Wait(); err == nil {
		t.Log("client connection closed")
	}
	eventually(t, func() bool { return len(e.live.Logins()) == 0 && len(e.live.Tunnels()) == 0 })
	if _, ok := e.live.End(live.Login, s.ID, live.ReasonEnded); ok {
		t.Fatal("ended twice")
	}
	eventually(t, func() bool { return e.audited(audit.SSHLogout, `"login":"`+s.ID+`"`, `"reason":"ended_by_owner"`) })
	if n := e.count(audit.SSHLogout); n != 2 {
		t.Fatalf("%d logout records for two logins:\n%s", n, e.audit)
	}
}

func TestClientName(t *testing.T) {
	for in, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.9":                 "OpenSSH_9.9",
		"SSH-2.0-libssh2_1.11.0 some comment": "libssh2_1.11.0",
		"SSH-2.0-<script>\x01\x7f":            "<script>",
		"SSH-2.0-" + strings.Repeat("a", 200): strings.Repeat("a", 48),
		"":                                    "",
	} {
		if got := clientName([]byte(in)); got != want {
			t.Errorf("clientName(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestForwardEntry: a forward's entry comes from the origin port its client
// sends: 0 (Go) and 65535 (ssh -W) have no listener, any other port is a
// local port forward.
func TestForwardEntry(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, tc := range []struct {
		origin uint32
		want   string
	}{{0, wire.EntryStdio}, {65535, wire.EntryStdio}, {54321, wire.EntryPort}} {
		payload := ssh.Marshal(directTCPIP{Host: "localhost", Port: uint32(e.port), OrigHost: "127.0.0.1", OrigPort: tc.origin})
		ch, reqs, err := c.OpenChannel("direct-tcpip", payload)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reqs)
		eventually(t, func() bool { return len(e.live.Tunnels()) == 1 })
		if got := e.live.Tunnels()[0].Entry; got != tc.want {
			t.Errorf("origin port %d: entry %q, want %q", tc.origin, got, tc.want)
		}
		_ = ch.Close()
		eventually(t, func() bool { return len(e.live.Tunnels()) == 0 })
	}
}
