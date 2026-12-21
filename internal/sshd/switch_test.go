package sshd

import (
	"net"
	"strconv"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

func (e *env) switches(t *testing.T, fn func(*store.Switches)) {
	t.Helper()
	if _, err := e.st.SetSwitches(fn); err != nil {
		t.Fatal(err)
	}
}

func ended(t *testing.T, c *ssh.Client, what string) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal(what)
	}
}

// The owner's master switch refuses logins, ends live sessions, and comes
// back without a restart.
func TestEndpointSwitch(t *testing.T) {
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

	e.switches(t, func(sw *store.Switches) { sw.SSHEndpoint = false })
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("logged in with the endpoint off")
	}
	cs, _ := newIssuer(t, e).issue(e.signer, time.Hour, "web-1")
	if _, err := e.login("web-1", cs); err == nil {
		t.Fatal("a certificate logged in with the endpoint off")
	}
	if nc, err := c.Dial("tcp", net.JoinHostPort("localhost", strconv.Itoa(e.port))); err == nil {
		nc.Close()
		t.Fatal("a live session opened a tunnel with the endpoint off")
	}
	ended(t, c, "a session outlived the endpoint being turned off")
	eventually(t, func() bool { return e.audited(audit.SSHLogout, `"reason":"revoked"`, "turned off") })
	// A closed door is not a failed login: nothing is counted against the address.
	if e.audited(audit.SSHLogin, `"ok":false`) {
		t.Fatalf("refusals while off were counted as failed logins:\n%s", e.audit)
	}

	e.switches(t, func(sw *store.Switches) { sw.SSHEndpoint = true })
	c2, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatalf("back on: %v", err)
	}
	c2.Close()
}

// Keys and certificates can be turned off separately.
func TestLoginMethodSwitches(t *testing.T) {
	e := setup(t)
	cs, _ := newIssuer(t, e).issue(e.signer, time.Hour, "web-1")
	byKey, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer byKey.Close()
	byCert, err := e.login("web-1", cs)
	if err != nil {
		t.Fatal(err)
	}
	defer byCert.Close()

	e.switches(t, func(sw *store.Switches) { sw.SSHKeys = false })
	if _, err := e.login("web-1", e.signer); err == nil {
		t.Fatal("a registered key logged in with keys off")
	}
	ended(t, byKey, "a key session outlived keys being turned off")
	c, err := e.login("web-1", cs)
	if err != nil {
		t.Fatalf("certificate with keys off: %v", err)
	}
	c.Close()
	if _, _, err := byCert.SendRequest("keepalive@openssh.com", true, nil); err != nil {
		t.Fatalf("the certificate session ended with keys off: %v", err)
	}

	e.switches(t, func(sw *store.Switches) { sw.SSHKeys, sw.SSHCerts = true, false })
	if _, err := e.login("web-1", cs); err == nil {
		t.Fatal("a certificate logged in with certificates off")
	}
	ended(t, byCert, "a certificate session outlived certificates being turned off")
	c, err = e.login("web-1", e.signer)
	if err != nil {
		t.Fatalf("key with certificates off: %v", err)
	}
	c.Close()
}
