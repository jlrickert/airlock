package sshtransport

import (
	"context"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

func readAll(t *testing.T, s transport.Session) (string, string, transport.Exit) {
	t.Helper()
	errc := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(s.Stderr()); errc <- b }()
	out, _ := io.ReadAll(s.Stdout())
	e, err := s.Wait()
	if err != nil {
		t.Fatal(err)
	}
	return string(out), string(<-errc), e
}

func TestSessionCommand(t *testing.T) {
	f := setup(t, store.RunnerKept)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := f.tr.OpenSession(ctx, f.conn, transport.SessionRequest{Command: "cat; echo oops >&2; exit 3", Env: map[string]string{"LANG": "C.UTF-8"}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	_, _ = io.WriteString(s.Stdin(), "hello\n")
	s.Stdin().Close()
	out, errOut, e := readAll(t, s)
	if out != "hello\n" || errOut != "oops\n" || e.Code != 3 {
		t.Fatalf("out %q err %q exit %+v", out, errOut, e)
	}
	if !slices.Contains(f.srv.Requests(), "env LANG=C.UTF-8") {
		t.Fatalf("requests %q", f.srv.Requests())
	}
	// The session has its own pooled client, apart from tool runs.
	f.tr.mu.Lock()
	_, ok := f.tr.clients[f.conn.Name+shellPool]
	f.tr.mu.Unlock()
	if !ok {
		t.Fatal("no shell pool entry")
	}
}

func TestSessionShellPTY(t *testing.T) {
	f := setup(t, store.RunnerKept)
	ctx := context.Background()
	s, err := f.tr.OpenSession(ctx, f.conn, transport.SessionRequest{PTY: &transport.PTY{Term: "xterm-256color", Width: 120, Height: 40}})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Resize(100, 30); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(s.Stdin(), "echo in-shell; exit 7\n")
	out, _, e := readAll(t, s)
	if !strings.Contains(out, "in-shell") || e.Code != 7 {
		t.Fatalf("out %q exit %+v", out, e)
	}
	reqs := f.srv.Requests()
	for _, want := range []string{"pty-req xterm-256color 120x40", "shell", "window-change 100x30"} {
		if !slices.Contains(reqs, want) {
			t.Fatalf("requests %q lack %q", reqs, want)
		}
	}
}

func TestSessionDropStartup(t *testing.T) {
	f := setup(t, store.RunnerKept)
	f.srv.mu.Lock()
	f.srv.banner = "*** authorised use only ***\n"
	f.srv.mu.Unlock()
	s, err := f.tr.OpenSession(context.Background(), f.conn, transport.SessionRequest{Command: "echo out; echo err >&2", DropStartup: true})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.Stdin().Close()
	out, errOut, e := readAll(t, s)
	if out != "out\n" || errOut != "err\n" || e.Code != 0 {
		t.Fatalf("out %q err %q exit %+v", out, errOut, e)
	}
	if _, err := f.tr.OpenSession(context.Background(), f.conn, transport.SessionRequest{DropStartup: true}); err == nil {
		t.Fatal("DropStartup without a command accepted")
	}
}

func TestSessionSubsystemRefused(t *testing.T) {
	f := setup(t, store.RunnerKept)
	if _, err := f.tr.OpenSession(context.Background(), f.conn, transport.SessionRequest{Subsystem: "sftp"}); err == nil {
		t.Fatal("refused subsystem accepted")
	}
}

// TestSessionSubsystem checks a subsystem's bytes both ways and that its
// exit status arrives: ssh.Session cannot wait for one.
func TestSessionSubsystem(t *testing.T) {
	f := setup(t, store.RunnerKept)
	s, err := f.tr.OpenSession(context.Background(), f.conn, transport.SessionRequest{Subsystem: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if _, err := io.WriteString(s.Stdin(), "packets"); err != nil {
		t.Fatal(err)
	}
	if err := s.Stdin().Close(); err != nil {
		t.Fatal(err)
	}
	out, _, e := readAll(t, s)
	if out != "packets" || e.Code != 3 || e.Signal != "" {
		t.Fatalf("out %q exit %+v", out, e)
	}
	if e2, err := s.Wait(); err != nil || e2 != e {
		t.Fatalf("second Wait: %+v, %v", e2, err)
	}
}
