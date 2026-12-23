package runner

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/stripe"
)

// The relay joins the lanes of a striped tunnel on the server. airlockd
// starts one per SSH connection pool ("airlock-runner relay") and writes a
// secret on its stdin. The relay listens on a unix socket in a private
// folder and prints the socket's path after protocol.Mark. airlockd then
// opens each lane as a direct-streamlocal channel to the socket, sends the
// secret and where the tunnel goes, and the relay connects there once all
// of a stream's lanes have come. It reaches only what airlockd asks for,
// which airlockd has already authorised; its reach is that of a
// direct-tcpip channel. It exits, removing its folder, when its stdin ends.

const (
	relayDirPrefix = "relay-"
	relaySocket    = "s"
	// relayJoin is how long a stream's lanes have to arrive, and a lane to
	// send its hello.
	relayJoin = 15 * time.Second
	// relayDial bounds connecting to the destination.
	relayDial = 10 * time.Second
	// relayPending bounds streams waiting for their lanes.
	relayPending = 64
)

type relayStream struct {
	hello stripe.Hello
	lanes []net.Conn
	got   int
	timer *time.Timer
}

type relay struct {
	secret [stripe.SecretLen]byte
	mu     sync.Mutex
	wait   map[[16]byte]*relayStream
	conns  map[net.Conn]struct{}
}

// ServeRelay runs the relay until stdin ends or ctx is done. home is where
// its folder goes (under .airlock).
func ServeRelay(ctx context.Context, stdin io.Reader, stdout io.Writer, home string) error {
	in := bufio.NewReader(stdin)
	line, err := in.ReadString('\n')
	if err != nil {
		return fmt.Errorf("relay: read secret: %w", err)
	}
	secret, err := hex.DecodeString(strings.TrimSpace(line))
	if err != nil || len(secret) != stripe.SecretLen {
		return errors.New("relay: the secret must be 64 hex digits")
	}
	r := &relay{wait: map[[16]byte]*relayStream{}, conns: map[net.Conn]struct{}{}}
	copy(r.secret[:], secret)
	clear(secret)

	base := filepath.Join(home, ".airlock")
	sweepRelays(base)
	dir, err := relayDir(base)
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(dir)
		// Only an empty folder goes: a kept runner and other relays stay.
		_ = os.Remove(base)
	}()
	sock := filepath.Join(dir, relaySocket)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", sock)
	if err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	defer func() { _ = ln.Close() }()
	if err := os.Chmod(sock, 0o600); err != nil {
		return fmt.Errorf("relay: %w", err)
	}
	ready, _ := json.Marshal(protocol.RelayReady{V: protocol.Version, Socket: sock})
	if _, err := fmt.Fprintf(stdout, "%s\n%s\n", protocol.Mark, ready); err != nil {
		return fmt.Errorf("relay: %w", err)
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		// airlockd sends nothing more; the end of stdin means its SSH
		// connection is gone.
		_, _ = io.Copy(io.Discard, in)
		cancel()
	}()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			break
		}
		go r.lane(c)
	}
	r.mu.Lock()
	for c := range r.conns {
		_ = c.Close()
	}
	r.mu.Unlock()
	return nil
}

// relayDir makes a relay's folder in base. It tries again when a relay that
// ended took base away in between.
func relayDir(base string) (dir string, err error) {
	for range 3 {
		if err = os.MkdirAll(base, 0o700); err != nil {
			return "", err
		}
		if dir, err = os.MkdirTemp(base, relayDirPrefix); !errors.Is(err, os.ErrNotExist) {
			return dir, err
		}
	}
	return "", err
}

// sweepRelays removes the folders of relays that are gone: their socket
// no longer answers.
func sweepRelays(base string) {
	dirs, _ := filepath.Glob(filepath.Join(base, relayDirPrefix+"*"))
	for _, d := range dirs {
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "unix", filepath.Join(d, relaySocket))
		if err == nil {
			_ = c.Close()
			continue
		}
		_ = os.RemoveAll(d)
	}
}

func (r *relay) track(c net.Conn, on bool) {
	r.mu.Lock()
	if on {
		r.conns[c] = struct{}{}
	} else {
		delete(r.conns, c)
	}
	r.mu.Unlock()
}

// lane reads one lane's hello and adds it to its stream; the last lane to
// arrive starts the stream.
func (r *relay) lane(c net.Conn) {
	r.track(c, true)
	_ = c.SetDeadline(time.Now().Add(relayJoin))
	h, err := stripe.ReadHello(c)
	if err != nil || subtle.ConstantTimeCompare(h.Secret[:], r.secret[:]) != 1 {
		r.drop(c)
		return
	}
	if msg := checkDest(h.Network, h.Addr); msg != "" {
		_ = stripe.WriteReply(c, msg)
		r.drop(c)
		return
	}
	r.mu.Lock()
	s := r.wait[h.ID]
	if s == nil {
		if len(r.wait) >= relayPending {
			r.mu.Unlock()
			_ = stripe.WriteReply(c, "too many tunnels starting")
			r.drop(c)
			return
		}
		id := h.ID
		s = &relayStream{hello: h, lanes: make([]net.Conn, h.Lanes)}
		s.timer = time.AfterFunc(relayJoin, func() { r.expire(id) })
		r.wait[h.ID] = s
	}
	if h.Lanes != s.hello.Lanes || h.Network != s.hello.Network || h.Addr != s.hello.Addr || s.lanes[h.Lane] != nil {
		r.mu.Unlock()
		_ = stripe.WriteReply(c, "lane does not match its tunnel")
		r.drop(c)
		return
	}
	s.lanes[h.Lane] = c
	s.got++
	if s.got < len(s.lanes) {
		r.mu.Unlock()
		return
	}
	delete(r.wait, h.ID)
	s.timer.Stop()
	r.mu.Unlock()
	r.start(s)
}

func (r *relay) drop(c net.Conn) {
	_ = c.Close()
	r.track(c, false)
}

// expire refuses a stream whose lanes did not all come in time.
func (r *relay) expire(id [16]byte) {
	r.mu.Lock()
	s := r.wait[id]
	delete(r.wait, id)
	r.mu.Unlock()
	if s == nil {
		return
	}
	for _, c := range s.lanes {
		if c != nil {
			_ = stripe.WriteReply(c, "not every lane arrived")
			r.drop(c)
		}
	}
}

// checkDest allows a loopback TCP port or an absolute socket path: the
// destinations airlockd tunnels to.
func checkDest(network, addr string) string {
	switch network {
	case "tcp":
		host, _, err := net.SplitHostPort(addr)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			return "the relay reaches only loopback ports"
		}
	case "unix":
		if !filepath.IsAbs(addr) || filepath.Clean(addr) != addr {
			return "the relay needs an absolute socket path"
		}
	default:
		return "unknown network " + network
	}
	return ""
}

// start connects to the destination, answers every lane and pipes.
func (r *relay) start(s *relayStream) {
	target, err := (&net.Dialer{Timeout: relayDial}).DialContext(context.Background(), s.hello.Network, s.hello.Addr)
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	lanes := make([]io.ReadWriteCloser, len(s.lanes))
	for i, c := range s.lanes {
		if err := stripe.WriteReply(c, msg); err != nil && msg == "" {
			msg = err.Error()
		}
		_ = c.SetDeadline(time.Time{})
		lanes[i] = c
	}
	if msg != "" {
		if target != nil {
			_ = target.Close()
		}
		for _, c := range s.lanes {
			r.drop(c)
		}
		return
	}
	relayPipe(stripe.New(lanes), target)
	for _, c := range s.lanes {
		r.track(c, false)
	}
}

// relayPipe copies both ways, passing each half-close on. A broken stream
// resets the destination's connection, so it never takes a cut-off stream
// for a whole one.
func relayPipe(sc *stripe.Conn, target net.Conn) {
	var wg sync.WaitGroup
	var once sync.Once
	abort := func() {
		once.Do(func() {
			if tc, ok := target.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = target.Close()
			_ = sc.Close()
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := make([]byte, stripe.MaxFrame)
		if _, err := io.CopyBuffer(writeOnly{target}, readOnly{sc}, buf); err != nil {
			abort()
			return
		}
		if cw, ok := target.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, stripe.MaxFrame)
		if _, err := io.CopyBuffer(writeOnly{sc}, readOnly{target}, buf); err != nil {
			abort()
			return
		}
		if err := sc.CloseWrite(); err != nil {
			abort()
		}
	}()
	wg.Wait()
	_ = target.Close()
	_ = sc.Close()
}

// writeOnly and readOnly hide ReaderFrom and WriterTo, so the copies use
// their frame-sized buffers.
type writeOnly struct{ w io.Writer }

func (w writeOnly) Write(p []byte) (int, error) { return w.w.Write(p) }

type readOnly struct{ r io.Reader }

func (r readOnly) Read(p []byte) (int, error) { return r.r.Read(p) }
