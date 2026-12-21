package sshd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
)

// fakeSession acts like a server: a shell echoes lines ("exit N" ends
// it), "hang" waits for a signal, other commands print and exit 3.
func (e *env) fakeSession(_ context.Context, _ store.Connection, req transport.SessionRequest) (transport.Session, error) {
	e.mu.Lock()
	e.reqs = append(e.reqs, req)
	e.mu.Unlock()
	return fake.NewSession(func(in io.Reader, out, errOut io.Writer, sig <-chan string) transport.Exit {
		switch {
		case req.Subsystem == "sftp":
			_, _ = io.Copy(out, in)
			return transport.Exit{}
		case req.Command == "":
			sc := bufio.NewScanner(in)
			for sc.Scan() {
				var code int
				if _, err := fmt.Sscanf(sc.Text(), "exit %d", &code); err == nil {
					return transport.Exit{Code: code}
				}
				fmt.Fprintf(out, "$ %s\n", sc.Text())
			}
			return transport.Exit{}
		case req.Command == "hang":
			return transport.Exit{Code: -1, Signal: <-sig}
		default:
			fmt.Fprintf(out, "ran: %s\n", req.Command)
			fmt.Fprintln(errOut, "warn")
			return transport.Exit{Code: 3}
		}
	}), nil
}

func TestShellThroughEndpoint(t *testing.T) {
	e := setup(t)
	c, err := e.login("web-3", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Interactive shell with a terminal.
	sess, _ := c.NewSession()
	_ = sess.Setenv("LANG", "C.UTF-8")
	_ = sess.Setenv("LD_PRELOAD", "/tmp/x.so")
	if err := sess.RequestPty("xterm-256color", 40, 120, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		t.Fatal(err)
	}
	in, _ := sess.StdinPipe()
	var out strings.Builder
	sess.Stdout = &out
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	_ = sess.WindowChange(30, 100)
	_, _ = io.WriteString(in, "hostname\nexit 5\n")
	var ee *ssh.ExitError
	if err := sess.Wait(); !errors.As(err, &ee) || ee.ExitStatus() != 5 {
		t.Fatalf("wait: %v", err)
	}
	if out.String() != "$ hostname\n" {
		t.Fatalf("out %q", out.String())
	}
	e.mu.Lock()
	req := e.reqs[0]
	e.mu.Unlock()
	if req.PTY == nil || req.PTY.Term != "xterm-256color" || req.PTY.Width != 120 || req.PTY.Height != 40 || req.PTY.Modes[ssh.ECHO] != 0 ||
		req.Env["LANG"] != "C.UTF-8" || req.Env["LD_PRELOAD"] != "" {
		t.Fatalf("request %+v pty %+v", req, req.PTY)
	}

	// One command, without a terminal.
	sess, _ = c.NewSession()
	var o, eo strings.Builder
	sess.Stdout, sess.Stderr = &o, &eo
	if err := sess.Run("uptime"); !errors.As(err, &ee) || ee.ExitStatus() != 3 {
		t.Fatalf("run: %v", err)
	}
	if o.String() != "ran: uptime\n" || eo.String() != "warn\n" {
		t.Fatalf("out %q err %q", o.String(), eo.String())
	}

	// A signal ends a hanging command and comes back as exit-signal.
	sess, _ = c.NewSession()
	if err := sess.Start("hang"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	_ = sess.Signal(ssh.SIGINT)
	if err := sess.Wait(); !errors.As(err, &ee) || ee.Signal() != "INT" {
		t.Fatalf("hang: %v", err)
	}

	// sftp is passed on; other subsystems are refused.
	sess, _ = c.NewSession()
	if err := sess.RequestSubsystem("sftp"); err != nil {
		t.Fatalf("sftp: %v", err)
	}
	sess.Close()
	sess, _ = c.NewSession()
	if err := sess.RequestSubsystem("netconf"); err == nil {
		t.Fatal("netconf subsystem accepted")
	}
	sess.Close()

	// Every session was recorded and audited.
	l, err := e.rec.List(recording.Filter{Connection: "web-3"})
	if err != nil || len(l) != 4 {
		t.Fatalf("recordings %+v %v", l, err)
	}
	for _, i := range l {
		if i.Who != "sshkey:laptop" {
			t.Fatalf("who %q", i.Who)
		}
	}
	a := e.audit.String()
	if strings.Count(a, `"msg":"shell_open"`) < 4 || !strings.Contains(a, `"mode":"subsystem"`) {
		t.Fatalf("audit:\n%s", a)
	}
}

func TestShellRefusedWithoutAllowShell(t *testing.T) {
	e := setup(t)
	// web-2 has no tunnel ports and no shells: no login at all.
	if c, err := e.login("web-2", e.signer); err == nil {
		c.Close()
		t.Fatal("logged in to a connection with nothing to offer")
	}
	// web-1 has tunnel ports but no shells.
	c, err := e.login("web-1", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if s, err := c.NewSession(); err == nil {
		s.Close()
		t.Fatal("session opened on web-1")
	}
	// Turning shells off ends an open shell.
	c3, err := e.login("web-3", e.signer)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	sess, _ := c3.NewSession()
	stdin, _ := sess.StdinPipe() // kept open: the shell runs until revoked
	defer stdin.Close()
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UpdateConnection("web-3", func(c *store.Connection) error { c.AllowShell = false; return nil }); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("shell outlived allow_shell")
	}
	// So does the login: web-3 has nothing else to offer.
	eventually(t, func() bool {
		return e.audited(audit.ShellClose, `"reason":"revoked"`) &&
			e.audited(audit.SSHLogout, `"reason":"revoked"`, `"detail":"connection has no tunnel ports or services, and no shells"`)
	})
}

// TestPTYWithoutSize covers ssh -tt with a script on stdin: the client has
// no terminal of its own and asks for one of 0x0.
func TestPTYWithoutSize(t *testing.T) {
	pty, ok := ptyFrom(ssh.Marshal(ptyReq{Term: "dumb"}))
	if !ok || pty.Width != 80 || pty.Height != 24 || pty.Term != "dumb" {
		t.Fatalf("pty %+v ok %v", pty, ok)
	}
	pty, ok = ptyFrom(ssh.Marshal(ptyReq{Term: "xterm", Cols: 132, Rows: 50, Modes: string([]byte{53, 0, 0, 0, 1, 0})}))
	if !ok || pty.Width != 132 || pty.Height != 50 || pty.Modes[53] != 1 {
		t.Fatalf("pty %+v ok %v", pty, ok)
	}
	if _, ok := ptyFrom([]byte{1, 2}); ok {
		t.Fatal("a malformed pty-req accepted")
	}
}
