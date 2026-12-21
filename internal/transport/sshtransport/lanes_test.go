package sshtransport

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/runner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// TestRelayHelper is the relay when the fake runner is started as
// "relay": the test binary runs itself, as in os/exec's own tests.
func TestRelayHelper(t *testing.T) {
	if os.Getenv("AIRLOCK_TEST_RELAY_HELPER") != "1" {
		t.Skip("the relay of the lane tests")
	}
	if err := runner.ServeRelay(context.Background(), os.Stdin, os.Stdout, os.Getenv("AIRLOCK_TEST_RELAY_HOME")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// laneSetup is setup with tunnel lanes and a fake runner whose "relay"
// is the real one. The relay's home is short: a unix socket path has a
// limit (104 bytes on macOS) that t.TempDir() can pass.
func laneSetup(t *testing.T, mode string, lanes int) *fixture {
	t.Helper()
	f := setup(t, mode)
	f.tr.cfg.TunnelLanes = lanes
	home, err := os.MkdirTemp("/tmp", "ln")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	relay := fmt.Sprintf("if [ \"$1\" = relay ]; then AIRLOCK_TEST_RELAY_HELPER=1 AIRLOCK_TEST_RELAY_HOME=%s exec %s -test.run='^TestRelayHelper$'; fi\n", home, os.Args[0])
	script := strings.Replace(string(fakeRunner("v1")), "esac\n", "esac\n"+relay, 1)
	f.bin = runnerBinary([]byte(script))
	return f
}

// echoTrailer serves on the loopback: it echoes until EOF, then writes
// how many bytes it saw, proving the half-close came through.
func echoTrailer(t *testing.T) int {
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
	return ln.Addr().(*net.TCPAddr).Port
}

func lanesOf(c net.Conn) int {
	if l, ok := c.(interface{ Lanes() int }); ok {
		return l.Lanes()
	}
	return 0
}

// exchange sends payload, half-closes, and checks the echo and trailer.
func exchange(t *testing.T, c net.Conn, payload []byte) {
	t.Helper()
	go func() {
		_, _ = c.Write(payload)
		_ = c.(wire.CloseWriter).CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	want := append(bytes.Clone(payload), fmt.Sprintf("|%d", len(payload))...)
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d bytes, want %d", len(got), len(want))
	}
}

func countPrefix(list []string, prefix string) int {
	n := 0
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

func TestDialLanes(t *testing.T) {
	for _, mode := range []string{store.RunnerKept, store.RunnerEphemeral} {
		t.Run(mode, func(t *testing.T) {
			f := laneSetup(t, mode, 4)
			port := echoTrailer(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			payload := make([]byte, 5<<20+3)
			_, _ = rand.Read(payload)

			for range 2 {
				c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
				if err != nil {
					t.Fatal(err)
				}
				if n := lanesOf(c); n != 4 {
					t.Fatalf("lanes = %d, want 4", n)
				}
				exchange(t, c, payload)
				c.Close()
			}
			// One relay serves every tunnel; each lane has its own SSH
			// connection; the lanes are socket forwards, not port ones.
			relays := 0
			for _, c := range f.srv.Commands() {
				if strings.HasSuffix(c, " relay") {
					relays++
				}
			}
			if relays != 1 {
				t.Errorf("relay started %d times, want 1: %q", relays, f.srv.Commands())
			}
			if got := f.srv.Logins(); got != 4 {
				t.Errorf("%d SSH logins, want one per lane (4)", got)
			}
			if n := countPrefix(f.srv.Forwards(), "/tmp/ln"); n != 8 {
				t.Errorf("%d socket forwards to the relay, want 8: %q", n, f.srv.Forwards())
			}

			// A closed port: refused like a direct-tcpip channel.
			ln, _ := net.Listen("tcp", "127.0.0.1:0")
			closed := ln.Addr().(*net.TCPAddr).Port
			ln.Close()
			if _, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: closed}); !errors.Is(err, transport.ErrTunnel) {
				t.Errorf("closed port: %v, want ErrTunnel", err)
			}

			// Uninstall stops the relay; the next tunnel starts a new one
			// and is striped again.
			f.tr.stopRelay(f.conn.Name)
			c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
			if err != nil {
				t.Fatal(err)
			}
			if n := lanesOf(c); n != 4 {
				t.Errorf("lanes after the relay was stopped = %d, want 4", n)
			}
			exchange(t, c, payload[:1<<20])
			c.Close()
			relays = 0
			for _, c := range f.srv.Commands() {
				if strings.HasSuffix(c, " relay") {
					relays++
				}
			}
			if relays != 2 {
				t.Errorf("relay started %d times, want 2", relays)
			}
		})
	}
}

func TestDialOneChannel(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	payload := bytes.Repeat([]byte("x"), 1<<20)

	// No runner: one channel, no relay.
	f := laneSetup(t, store.RunnerNone, 4)
	port := echoTrailer(t)
	c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	if n := lanesOf(c); n != 1 {
		t.Errorf("runner none: %d lanes", n)
	}
	exchange(t, c, payload)
	c.Close()

	// A server that refuses socket forwarding: the relay starts, lanes
	// are refused, the tunnel falls back to one channel, and later
	// tunnels go straight to one channel.
	f = laneSetup(t, store.RunnerKept, 4)
	f.srv.noStreamLocal = true
	port = echoTrailer(t)
	for range 2 {
		c, err := f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
		if err != nil {
			t.Fatal(err)
		}
		if n := lanesOf(c); n != 1 {
			t.Errorf("no streamlocal: %d lanes", n)
		}
		exchange(t, c, payload)
		c.Close()
	}
	if n := countPrefix(f.srv.Forwards(), "127.0.0.1:"); n != 2 {
		t.Errorf("%d port forwards, want 2: %q", n, f.srv.Forwards())
	}

	// A runner that cannot relay (an old one): one channel once the
	// relay's start times out.
	defer func(d time.Duration) { relayStart = d }(relayStart)
	relayStart = time.Second
	f = laneSetup(t, store.RunnerKept, 4)
	f.bin = runnerBinary(fakeRunner("v1"))
	port = echoTrailer(t)
	c, err = f.tr.Dial(ctx, f.conn, transport.Dest{Port: port})
	if err != nil {
		t.Fatal(err)
	}
	if n := lanesOf(c); n != 1 {
		t.Errorf("old runner: %d lanes", n)
	}
	exchange(t, c, payload)
	c.Close()
}
