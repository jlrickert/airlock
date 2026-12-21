package sshd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func echoed(t *testing.T, c *ssh.Client, dest string) {
	t.Helper()
	fc, err := c.Dial("tcp", dest)
	if err != nil {
		t.Fatalf("%s: %v", dest, err)
	}
	defer fc.Close()
	go func() {
		_, _ = fc.Write([]byte("select 1;"))
		_ = fc.(wire.CloseWriter).CloseWrite()
	}()
	got, err := io.ReadAll(fc)
	if err != nil || !bytes.Equal(got, []byte("select 1;|9")) {
		t.Fatalf("%s: %q, %v", dest, got, err)
	}
}

// TestServiceForward: the destination host of a forward names one of the
// connection's services; a key bound to a token is held to the services
// its token lists.
func TestServiceForward(t *testing.T) {
	e := setup(t)
	if _, err := e.st.UpdateConnection("web-1", func(c *store.Connection) error {
		c.Services = map[string]store.Service{"sql": {Port: e.port}, "mail": {Port: 6000}}
		c.TunnelPorts = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// The owner's key: any service by name, and a port service's port by number.
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	echoed(t, c, "sql:1")
	echoed(t, c, net.JoinHostPort("localhost", strconv.Itoa(e.port)))
	var oe *ssh.OpenChannelError
	for _, dest := range []string{"nosuch:1", "example.com:80", "localhost:22"} {
		if _, err := c.Dial("tcp", dest); !errors.As(err, &oe) || oe.Reason != ssh.Prohibited {
			t.Errorf("%s: %v", dest, err)
		}
	}

	// An agent's key: only the token's services, and failures say nothing.
	key := e.agentKey(t, store.Token{Name: "db", Connections: store.Scope{Names: []string{"web-1"}}, Services: []string{"sql"}})
	ac, err := e.login("web-1", key)
	if err != nil {
		t.Fatal(err)
	}
	defer ac.Close()
	echoed(t, ac, "sql:5432")
	echoed(t, ac, net.JoinHostPort("127.0.0.1", strconv.Itoa(e.port)))
	for _, dest := range []string{"mail:1", "localhost:6000"} {
		if _, err := ac.Dial("tcp", dest); !errors.As(err, &oe) || oe.Reason != ssh.Prohibited {
			t.Errorf("agent %s: %v", dest, err)
		}
	}
	if _, err := e.st.UpdateToken("db", func(tk *store.Token) error { tk.Services = []string{"sql", "mail"}; return nil }); err != nil {
		t.Fatal(err)
	}
	// mail ends in port 6000, where the fake server has nothing listening.
	if _, err := ac.Dial("tcp", "mail:1"); !errors.As(err, &oe) || oe.Reason != ssh.ConnectionFailed || strings.Contains(oe.Message, "listening") {
		t.Errorf("agent dial failure: %v", err)
	}
	if _, err := c.Dial("tcp", "mail:1"); !errors.As(err, &oe) || !strings.Contains(oe.Message, "listening") {
		t.Errorf("owner dial failure: %v", err)
	}
	eventually(t, func() bool {
		return strings.Contains(e.audit.String(), fmt.Sprintf(`"port":%d,"service":"sql"`, e.port))
	})

	// A token with services only, on a connection with none of them: no login.
	if _, err := e.st.UpdateToken("db", func(tk *store.Token) error { tk.Services = []string{"ftp"}; return nil }); err != nil {
		t.Fatal(err)
	}
	if c2, err := e.login("web-1", key); err == nil {
		c2.Close()
		t.Error("logged in with nothing the token may use")
	}
}
