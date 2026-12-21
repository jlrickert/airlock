package shell_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/transport/fake"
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
	auth    *access.Authority
	live    *live.Registry
	svc     *shell.Service
	srv     *httptest.Server
	rec     *recording.Store
	audit   *syncBuf
	secrets map[string]string
	mu      sync.Mutex
	last    *fake.Session
	reqs    []transport.SessionRequest
}

// fakeServer acts like a server: a shell echoes lines ("exit N" ends
// it), "cat" copies stdin, "hang" waits for a signal, anything else
// prints "ran: CMD" and "warn" and exits 3.
func fakeServer(req transport.SessionRequest) func(io.Reader, io.Writer, io.Writer, <-chan string) transport.Exit {
	return func(in io.Reader, out, errOut io.Writer, sig <-chan string) transport.Exit {
		switch req.Command {
		case "":
			sc := bufio.NewScanner(in)
			for sc.Scan() {
				var code int
				if _, err := fmt.Sscanf(sc.Text(), "exit %d", &code); err == nil {
					return transport.Exit{Code: code}
				}
				fmt.Fprintf(out, "$ %s\n", sc.Text())
			}
			return transport.Exit{}
		case "cat":
			_, _ = io.Copy(out, in)
			return transport.Exit{}
		case "hang":
			select {
			case s := <-sig:
				return transport.Exit{Code: -1, Signal: s}
			case <-time.After(10 * time.Second):
				return transport.Exit{}
			}
		case "big":
			_, _ = out.Write(bytes.Repeat([]byte("x"), 5000))
			return transport.Exit{}
		default:
			fmt.Fprintf(out, "ran: %s\n", req.Command)
			fmt.Fprintln(errOut, "warn")
			return transport.Exit{Code: 3}
		}
	}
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
	for _, c := range []store.Connection{
		{Name: "web-1", Host: "canaryhost-7f3a.internal", User: "canaryuser9", Credential: "key", AllowShell: true},
		{Name: "web-2", Host: "10.0.0.2", User: "deploy", Credential: "key", AllowShell: true},
		{Name: "noshell", Host: "10.0.0.3", User: "deploy", Credential: "key"},
	} {
		if _, err := st.CreateConnection(c); err != nil {
			t.Fatal(err)
		}
	}
	e := &env{st: st, audit: &syncBuf{}, secrets: map[string]string{}}
	for _, tok := range []store.Token{
		{Name: "agent", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1", "web-2", "noshell"}}, Shell: true},
		{Name: "noshell-token", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}},
		{Name: "far", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Shell: true, CIDRs: []string{"10.0.0.0/8"}},
		{Name: "owner", Kind: store.TokenOwner},
	} {
		_, secret, err := st.CreateToken(tok)
		if err != nil {
			t.Fatal(err)
		}
		e.secrets[tok.Name] = secret
	}
	tr := &fake.Transport{SessionFunc: func(_ context.Context, conn store.Connection, req transport.SessionRequest) (transport.Session, error) {
		if conn.Name == "web-2" {
			return nil, fmt.Errorf("%w: dial canaryhost-7f3a.internal as canaryuser9", transport.ErrUnreachable)
		}
		s := fake.NewSession(fakeServer(req))
		e.mu.Lock()
		e.last, e.reqs = s, append(e.reqs, req)
		e.mu.Unlock()
		return s, nil
	}}
	e.rec = &recording.Store{Dir: filepath.Join(t.TempDir(), "recordings")}
	log := audit.NewLog(slog.NewJSONHandler(e.audit, nil))
	e.auth = access.New(st, log)
	e.live = live.New(live.Config{Store: st, Grants: e.auth.Grants})
	t.Cleanup(func() { _ = e.live.Close(context.Background()) })
	e.svc = shell.New(shell.Config{Store: st, Transport: tr, Recordings: e.rec, Access: e.auth, Live: e.live, Limits: limits, Audit: log})
	e.srv = httptest.NewServer(e.svc.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// session drives one shell over the HTTPS endpoint.
type session struct {
	t     *testing.T
	nc    net.Conn
	fw    *wire.FrameWriter
	out   *syncBuf
	errs  *syncBuf
	exitc chan wire.ShellExit
}

func (e *env) open(t *testing.T, bearer, conn string, req wire.ShellOpen) (*session, error) {
	nc, err := client.New(e.srv.URL, "").DialShell(context.Background(), bearer, conn, req)
	if err != nil {
		return nil, err
	}
	s := &session{t: t, nc: nc, fw: &wire.FrameWriter{W: nc}, out: &syncBuf{}, errs: &syncBuf{}, exitc: make(chan wire.ShellExit, 1)}
	go func() {
		br := bufio.NewReader(nc)
		for {
			typ, p, err := wire.ReadFrame(br)
			if err != nil {
				close(s.exitc)
				return
			}
			switch typ {
			case wire.FrameStdout:
				_, _ = s.out.Write(p)
			case wire.FrameStderr:
				_, _ = s.errs.Write(p)
			case wire.FrameExit:
				var x wire.ShellExit
				_ = json.Unmarshal(p, &x)
				s.exitc <- x
				return
			}
		}
	}()
	t.Cleanup(func() { nc.Close() })
	return s, nil
}

func (s *session) send(typ byte, p string) {
	s.t.Helper()
	if err := s.fw.Frame(typ, []byte(p)); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) wait() wire.ShellExit {
	s.t.Helper()
	select {
	case x, ok := <-s.exitc:
		if !ok {
			s.t.Fatal("connection closed without an exit frame")
		}
		return x
	case <-time.After(10 * time.Second):
		s.t.Fatal("no exit")
	}
	return wire.ShellExit{}
}

func transcript(t *testing.T, rs *recording.Store, id string) string {
	t.Helper()
	f, _, err := rs.Open(id)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	b, _ := io.ReadAll(f)
	return string(b)
}

func TestAgentShellRecorded(t *testing.T) {
	e := setup(t, live.Limits{})
	s, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{PTY: true, Term: "xterm", Cols: 100, Rows: 30, Env: map[string]string{"LANG": "C.UTF-8", "LD_PRELOAD": "/x"}})
	if err != nil {
		t.Fatal(err)
	}
	s.send(wire.FrameResize, `{"cols":120,"rows":40}`)
	s.send(wire.FrameStdin, "whoami\n")
	s.send(wire.FrameStdin, "exit 4\n")
	x := s.wait()
	if x.Code != 4 || x.Reason != shell.ReasonExited || !recording.ValidID(x.Recording) {
		t.Fatalf("exit %+v", x)
	}
	if s.out.String() != "$ whoami\n" {
		t.Fatalf("out %q", s.out.String())
	}
	e.mu.Lock()
	req := e.reqs[0]
	resizes, _ := e.last.Seen()
	e.mu.Unlock()
	if req.PTY == nil || req.PTY.Term != "xterm" || req.PTY.Width != 100 || req.Env["LANG"] != "C.UTF-8" || req.Env["LD_PRELOAD"] != "" {
		t.Fatalf("request %+v %+v", req, req.PTY)
	}
	if len(resizes) != 1 || resizes[0] != [2]int{120, 40} {
		t.Fatalf("resizes %v", resizes)
	}
	tr := transcript(t, e.rec, x.Recording)
	for _, want := range []string{`"who":"agent:agent"`, `"kind":"shell"`, `"i","whoami\n"`, `"o","$ whoami\n"`, `"r","120x40"`, `"m","exit 4; exited"`} {
		if !strings.Contains(tr, want) {
			t.Fatalf("transcript lacks %s:\n%s", want, tr)
		}
	}
	a := e.audit.String()
	if !strings.Contains(a, `"msg":"shell_open"`) || !strings.Contains(a, `"msg":"shell_close"`) || !strings.Contains(a, x.Recording) {
		t.Fatalf("audit:\n%s", a)
	}
}

func TestCommandStreams(t *testing.T) {
	e := setup(t, live.Limits{})
	s, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{Command: "cat"})
	if err != nil {
		t.Fatal(err)
	}
	s.send(wire.FrameStdin, "piped data")
	s.send(wire.FrameEOF, "")
	if x := s.wait(); x.Code != 0 || s.out.String() != "piped data" {
		t.Fatalf("exit %+v out %q", x, s.out.String())
	}

	s, _ = e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{Command: "uname -a"})
	s.send(wire.FrameEOF, "")
	x := s.wait()
	if x.Code != 3 || s.out.String() != "ran: uname -a\n" || s.errs.String() != "warn\n" {
		t.Fatalf("exit %+v out %q err %q", x, s.out.String(), s.errs.String())
	}
	if tr := transcript(t, e.rec, x.Recording); !strings.Contains(tr, `"command":"uname -a"`) || !strings.Contains(tr, `"kind":"exec"`) {
		t.Fatalf("transcript:\n%s", tr)
	}

	s, _ = e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{Command: "hang"})
	s.send(wire.FrameSignal, "TERM")
	s.send(wire.FrameSignal, "STOP") // not allowed: ignored
	if x := s.wait(); x.Signal != "TERM" {
		t.Fatalf("exit %+v", x)
	}
	_, sigs := e.last.Seen()
	if strings.Join(sigs, ",") != "TERM" {
		t.Fatalf("signals %v", sigs)
	}
}

func TestShellRefusals(t *testing.T) {
	e := setup(t, live.Limits{})
	cases := []struct {
		name, bearer, conn string
		wantStatus         int
	}{
		{"no shell on token", e.secrets["noshell-token"], "web-1", 403},
		{"connection without allow_shell", e.secrets["agent"], "noshell", 403},
		{"address outside cidrs", e.secrets["far"], "web-1", 403},
		{"owner token directly", e.secrets["owner"], "web-1", 401},
		{"unknown token", "alk_nope", "web-1", 401},
		{"unknown connection", e.secrets["agent"], "nope", 403},
	}
	for _, c := range cases {
		_, err := e.open(t, c.bearer, c.conn, wire.ShellOpen{})
		var ce *client.Error
		if !errors.As(err, &ce) || ce.Status != c.wantStatus {
			t.Errorf("%s: %v, want HTTP %d", c.name, err, c.wantStatus)
		}
	}
	// A failed dial says nothing about the server to an agent.
	_, err := e.open(t, e.secrets["agent"], "web-2", wire.ShellOpen{})
	if err == nil || strings.Contains(err.Error(), "canary") {
		t.Fatalf("web-2: %v", err)
	}
	if l, _ := e.rec.List(recording.Filter{Connection: "noshell"}); len(l) != 0 {
		t.Fatalf("a refused session was recorded: %+v", l)
	}
}

func TestOwnerGrantSingleUse(t *testing.T) {
	e := setup(t, live.Limits{})
	owner, _ := e.st.GetToken("owner")
	secret, _, err := e.auth.Shells.Issue(owner, "web-1", time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	s, err := e.open(t, secret, "web-1", wire.ShellOpen{})
	if err != nil {
		t.Fatal(err)
	}
	s.send(wire.FrameStdin, "exit 0\n")
	s.wait()
	if _, err := e.open(t, secret, "web-1", wire.ShellOpen{}); err == nil {
		t.Fatal("a shell grant worked twice")
	}
	// A grant for one connection does not open another.
	secret, _, _ = e.auth.Shells.Issue(owner, "web-1", time.Now().Add(time.Minute))
	if _, err := e.open(t, secret, "noshell", wire.ShellOpen{}); err == nil {
		t.Fatal("grant used on another connection")
	}
	// A tunnel grant is not a shell grant.
	tsecret, _, _ := e.auth.Grants.Issue(owner, wire.Grant{Connection: "web-1", Port: 5432, Expires: time.Now().Add(time.Minute)})
	if _, err := e.open(t, tsecret, "web-1", wire.ShellOpen{}); err == nil {
		t.Fatal("tunnel grant opened a shell")
	}
}

func TestTakingShellAwayEndsSession(t *testing.T) {
	e := setup(t, live.Limits{IdleTimeout: time.Hour})
	s, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.UpdateToken("agent", func(tk *store.Token) error { tk.Shell = false; return nil }); err != nil {
		t.Fatal(err)
	}
	if x := s.wait(); x.Reason != shell.ReasonRevoked {
		t.Fatalf("exit %+v", x)
	}
}

func TestLimitsAndIdle(t *testing.T) {
	e := setup(t, live.Limits{PerConnection: 1, IdleTimeout: 300 * time.Millisecond})
	s, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{})
	if err != nil {
		t.Fatal(err)
	}
	var ce *client.Error
	if _, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{}); !errors.As(err, &ce) || ce.Status != 429 {
		t.Fatalf("second shell: %v", err)
	}
	if x := s.wait(); x.Reason != shell.ReasonIdle {
		t.Fatalf("exit %+v", x)
	}
	// The slot is free again.
	time.Sleep(50 * time.Millisecond)
	if len(e.live.Active(live.Shell)) != 0 {
		t.Fatalf("active %v", e.live.Active(live.Shell))
	}
}

func TestRecordingFailureRefuses(t *testing.T) {
	e := setup(t, live.Limits{})
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	e.rec.Dir = filepath.Join(blocker, "rec")
	if _, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{}); err == nil {
		t.Fatal("a session started without a recording")
	}
	if !strings.Contains(e.audit.String(), `"ok":false`) {
		t.Fatalf("audit:\n%s", e.audit.String())
	}
}

func TestRecordingLimitEndsSession(t *testing.T) {
	e := setup(t, live.Limits{})
	e.rec.Max = 2000
	s, err := e.open(t, e.secrets["agent"], "web-1", wire.ShellOpen{Command: "big"})
	if err != nil {
		t.Fatal(err)
	}
	s.send(wire.FrameEOF, "")
	if x := s.wait(); x.Reason != shell.ReasonRecording {
		t.Fatalf("exit %+v", x)
	}
	if s.out.Len() >= 5000 {
		t.Fatal("output passed the recording limit")
	}
}

func (s *syncBuf) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Len()
}

func TestRunCommand(t *testing.T) {
	e := setup(t, live.Limits{})
	conn, _ := e.st.GetConnection("web-1")
	who := access.Principal{Actor: audit.Actor{Kind: access.KindAgent, Name: "agent"}}
	res, err := e.svc.RunCommand(context.Background(), who, conn, "uptime", time.Minute, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if res.Exit.Code != 3 || string(res.Stdout) != "ran: uptime\n" || string(res.Stderr) != "warn\n" || res.TimedOut || res.Truncated {
		t.Fatalf("result %+v", res)
	}
	e.mu.Lock()
	if !e.reqs[0].DropStartup || e.reqs[0].PTY != nil {
		t.Fatalf("request %+v", e.reqs[0])
	}
	e.mu.Unlock()
	if tr := transcript(t, e.rec, res.Recording); !strings.Contains(tr, `"kind":"run_command"`) {
		t.Fatalf("transcript:\n%s", tr)
	}

	res, _ = e.svc.RunCommand(context.Background(), who, conn, "big", time.Minute, 100)
	if !res.Truncated || len(res.Stdout) != 100 {
		t.Fatalf("truncation: %+v", res)
	}
	res, _ = e.svc.RunCommand(context.Background(), who, conn, "hang", 100*time.Millisecond, 100)
	if !res.TimedOut || res.Exit.Signal != "TERM" {
		t.Fatalf("timeout: %+v", res)
	}
	noshell, _ := e.st.GetConnection("noshell")
	if _, err := e.svc.RunCommand(context.Background(), who, noshell, "uptime", time.Minute, 100); !errors.Is(err, shell.ErrNotAllowed) {
		t.Fatalf("noshell: %v", err)
	}
}
