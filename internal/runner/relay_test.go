package runner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/stripe"
)

type relayRun struct {
	stdin  *io.PipeWriter
	socket string
	secret [stripe.SecretLen]byte
	done   chan error
	home   string
}

// shortHome is a home folder whose socket path fits the platform's limit
// (104 bytes on macOS), which t.TempDir() can pass.
func shortHome(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "rl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func startRelay(t *testing.T, home string) *relayRun {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	r := &relayRun{stdin: inW, done: make(chan error, 1), home: home}
	if _, err := rand.Read(r.secret[:]); err != nil {
		t.Fatal(err)
	}
	go func() { r.done <- ServeRelay(context.Background(), inR, outW, home); outW.Close() }()
	if _, err := io.WriteString(inW, hex.EncodeToString(r.secret[:])+"\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(outR)
	if l, _ := br.ReadString('\n'); strings.TrimSpace(l) != protocol.Mark {
		t.Fatalf("first line %q, want the mark", l)
	}
	l, _ := br.ReadString('\n')
	var ready protocol.RelayReady
	if err := json.Unmarshal([]byte(l), &ready); err != nil || ready.V != 1 {
		t.Fatalf("ready line %q: %v", l, err)
	}
	r.socket = ready.Socket
	t.Cleanup(func() { inW.Close() })
	return r
}

// lanes opens n lanes to network/addr and waits for the relay's answer.
func (r *relayRun) lanes(t *testing.T, n int, network, addr string) ([]io.ReadWriteCloser, error) {
	t.Helper()
	var id [16]byte
	_, _ = rand.Read(id[:])
	out := make([]io.ReadWriteCloser, n)
	for i := range n {
		c, err := net.Dial("unix", r.socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		h := stripe.Hello{Secret: r.secret, ID: id, Lane: uint8(i), Lanes: uint8(n), Network: network, Addr: addr}
		if _, err := h.WriteTo(c); err != nil {
			t.Fatal(err)
		}
		out[i] = c
	}
	for _, c := range out {
		if err := stripe.ReadReply(c); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// echo serves on ln: it reads everything, then writes it back upper-cased
// and half-closes, as a dump answering a query would.
func echo(t *testing.T, ln net.Listener) {
	t.Helper()
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				b, _ := io.ReadAll(c)
				_, _ = c.Write(bytes.ToUpper(b))
			}()
		}
	}()
}

func roundTrip(t *testing.T, lanes []io.ReadWriteCloser, msg string) {
	t.Helper()
	sc := stripe.New(lanes)
	defer sc.Close()
	if _, err := io.WriteString(sc, msg); err != nil {
		t.Fatal(err)
	}
	if err := sc.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(sc)
	if err != nil || string(got) != strings.ToUpper(msg) {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestRelayJoinsLanesToTCPAndSocket(t *testing.T) {
	home := shortHome(t)
	r := startRelay(t, home)
	if fi, err := os.Stat(filepath.Dir(r.socket)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("relay folder: %v %v", fi, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	echo(t, ln)
	lanes, err := r.lanes(t, 4, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, lanes, strings.Repeat("select * from big; ", 50000))

	sock := filepath.Join(home, "pg.sock")
	uln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	echo(t, uln)
	lanes, err = r.lanes(t, 2, "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	roundTrip(t, lanes, "over a socket")
}

func TestRelayRefuses(t *testing.T) {
	r := startRelay(t, shortHome(t))
	var re *stripe.RefusedError

	// A closed port: every lane hears why.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	if _, err := r.lanes(t, 2, "tcp", addr); !errors.As(err, &re) || !strings.Contains(re.Msg, "refused") {
		t.Errorf("closed port: %v", err)
	}
	// Only loopback ports and absolute socket paths.
	for _, d := range [][2]string{{"tcp", "10.0.0.1:5432"}, {"tcp", "example.com:80"}, {"unix", "rel/sock"}, {"udp", "127.0.0.1:53"}} {
		if _, err := r.lanes(t, 1, d[0], d[1]); !errors.As(err, &re) {
			t.Errorf("%s %s: %v, want refused", d[0], d[1], err)
		}
	}

	// A wrong secret gets no answer at all.
	c, err := net.Dial("unix", r.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	h := stripe.Hello{Lane: 0, Lanes: 1, Network: "tcp", Addr: "127.0.0.1:1"}
	_, _ = h.WriteTo(c)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 8)); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("wrong secret: read %d, %v; want the lane closed", n, err)
	}
}

func TestRelayCleansUp(t *testing.T) {
	home := shortHome(t)
	// A folder left by a relay that died: its socket answers nothing.
	stale := filepath.Join(home, ".airlock", relayDirPrefix+"dead")
	if err := os.MkdirAll(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, relaySocket), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := startRelay(t, home)
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stale relay folder kept: %v", err)
	}
	// A second relay leaves the first one's live folder alone.
	r2 := startRelay(t, home)
	if _, err := os.Stat(r.socket); err != nil {
		t.Errorf("live relay's socket removed: %v", err)
	}

	// The end of stdin (airlockd's connection gone) stops it and removes
	// its folder.
	r.stdin.Close()
	select {
	case err := <-r.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("relay did not stop")
	}
	if _, err := os.Stat(filepath.Dir(r.socket)); !os.IsNotExist(err) {
		t.Errorf("relay folder kept: %v", err)
	}
	r2.stdin.Close()
	<-r2.done
	// The last one takes .airlock too, unless a kept runner is in it.
	base := filepath.Join(home, ".airlock")
	if _, err := os.Stat(base); !os.IsNotExist(err) {
		t.Errorf(".airlock left behind: %v", err)
	}
	r3 := startRelay(t, home)
	if err := os.WriteFile(filepath.Join(base, "airlock-runner"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r3.stdin.Close()
	<-r3.done
	if left, _ := os.ReadDir(base); len(left) != 1 || left[0].Name() != "airlock-runner" {
		t.Errorf("left %v, want the kept runner", left)
	}
}

func TestRelayNeedsSecret(t *testing.T) {
	err := ServeRelay(context.Background(), strings.NewReader("nothex\n"), io.Discard, shortHome(t))
	if err == nil {
		t.Fatal("started without a proper secret")
	}
}
