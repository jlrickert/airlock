package sshtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

func streamDef(t *testing.T) *spec.Definition {
	t.Helper()
	d := shellDef(t, nil)
	d.Name, d.Stream = "db_dump", true
	return d
}

func (f *fixture) openStream(msg, body string) (transport.Stream, error) {
	f.t.Helper()
	raw, _ := json.Marshal(msg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return f.tr.OpenStream(ctx, f.conn, protocol.Request{RequestID: "s1", Tool: streamDef(f.t),
		Interpreter: []string{"/bin/sh", "{script}"}, Script: []byte(body),
		Params: map[string]json.RawMessage{"msg": raw}, Vars: map[string]string{"SITE": "a b"}})
}

// pump writes payload, ends the input and returns everything read.
func pump(s transport.Stream, payload []byte) ([]byte, error) {
	go func() {
		_, _ = s.Write(payload)
		_ = s.CloseWrite()
	}()
	return io.ReadAll(s)
}

func TestOpenStream(t *testing.T) {
	for _, mode := range []string{store.RunnerKept, store.RunnerEphemeral} {
		t.Run(mode, func(t *testing.T) {
			f := setup(t, mode)
			// What the account's startup files print never reaches the stream.
			f.srv.mu.Lock()
			f.srv.banner = "Welcome to web-1\n\x1b]0;title\x07"
			f.srv.mu.Unlock()
			payload := make([]byte, 2<<20)
			_, _ = rand.Read(payload)
			s, err := f.openStream("x", "unused by the fake runner")
			if err != nil {
				t.Fatal(err)
			}
			got, err := pump(s, payload)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, append(bytes.Clone(payload), "|end"...)) {
				t.Fatalf("stream returned %d bytes, want %d", len(got), len(payload)+4)
			}
			if code, stderr := s.Exit(); code != 0 || stderr != "script says hello\n" {
				t.Fatalf("exit %d, stderr %q", code, stderr)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			f.checkCommands()
			if mode == store.RunnerEphemeral {
				if got := f.homeEntries(); len(got) != 0 {
					t.Fatalf("an ephemeral stream left %v in home", got)
				}
			}

			// A script that fails ends the stream with an error the pipe
			// passes on as a broken connection.
			s, err = f.openStream("fail-me", "x")
			if err != nil {
				t.Fatal(err)
			}
			_, err = pump(s, []byte("abc"))
			var broken interface{ BrokenStream() bool }
			if !errors.As(err, &broken) || !broken.BrokenStream() {
				t.Fatalf("failed script: err = %v", err)
			}
			if code, _ := s.Exit(); code != 4 {
				t.Fatalf("exit %d, want 4", code)
			}
			s.Close()

			// A refusal by the runner comes back before any byte flows.
			if _, err := f.openStream("refuse-me", "x"); !errors.Is(err, transport.ErrRunner) || !strings.Contains(err.Error(), "invalid_params: db is not allowed") {
				t.Fatalf("refusal: %v", err)
			}
			if mode == store.RunnerEphemeral {
				if got := f.homeEntries(); len(got) != 0 {
					t.Fatalf("a refused ephemeral stream left %v in home", got)
				}
			}
		})
	}
}

func TestStreamNoneMode(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	payload := make([]byte, 1<<20)
	_, _ = rand.Read(payload)
	msg := "it's \"$(touch pwned)\" `id`\n"
	// The script sees its arguments whole, the cleared environment, and
	// the stream as its stdin.
	s, err := f.openStream(msg, `printf '<%s>' "$@" >&2; env | grep -c -e SERVER_ONLY >&2; cat; exit 0`)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pump(s, payload)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("stream returned %d bytes, want %d", len(got), len(payload))
	}
	if code, stderr := s.Exit(); code != 0 || stderr != "<one><"+msg+"><last>0\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	s.Close()
	if _, err := os.Stat(filepath.Join(f.srv.home, "pwned")); err == nil {
		t.Fatal("a parameter was run as a command")
	}
	if got := f.homeEntries(); len(got) != 0 {
		t.Fatalf("runner mode none left %v in home", got)
	}
	f.checkCommands()

	s, err = f.openStream("x", `cat >/dev/null; echo broke >&2; exit 9`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pump(s, []byte("abc")); err == nil {
		t.Fatal("a failed script ended the stream cleanly")
	}
	if code, stderr := s.Exit(); code != 9 || stderr != "broke\n" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	s.Close()
}

func TestDialSocket(t *testing.T) {
	f := setup(t, store.RunnerKept)
	dir, err := os.MkdirTemp("/tmp", "alk")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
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
	ctx := context.Background()
	c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Socket: path})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = c.Write([]byte("select 1;"))
		_ = c.(wire.CloseWriter).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "select 1;|9" {
		t.Fatalf("socket returned %q, %v", got, err)
	}
	c.Close()
	if _, err := f.tr.Dial(ctx, f.conn, transport.Dest{Socket: filepath.Join(dir, "none.sock")}); !errors.Is(err, transport.ErrTunnel) {
		t.Fatalf("missing socket: err = %v, want ErrTunnel", err)
	}
}
