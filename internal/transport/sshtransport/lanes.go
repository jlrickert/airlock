package sshtransport

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/capbuf"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/stripe"
	"github.com/jlrickert/airlock/internal/transport"
)

// Striped tunnels. One SSH channel moves at most its window (2 MiB) per
// round trip, so a far server caps every tunnel at a few tens of MB/s. On a
// connection with a runner, a port or socket tunnel instead runs over
// TunnelLanes channels, each on its own pooled SSH connection (one TCP
// connection's send buffer would cap them again). "airlock-runner relay",
// started once on the first tunnel client, joins the lanes on the server
// and connects to the destination. If the relay cannot start or the server
// refuses socket forwarding, tunnels on that client use one channel.

// relayStart bounds starting the relay (a var for tests).
var relayStart = 15 * time.Second

// relayProc is a running relay.
type relayProc struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	socket string
	secret [stripe.SecretLen]byte
}

// laneKey is the pool entry of lane i > 0 of a connection's tunnels.
func laneKey(conn string, i int) string { return conn + tunnelPool + "/lane-" + strconv.Itoa(i) }

// stopRelay ends the relay of the connection's tunnel client, if one runs,
// and with it the striped tunnels through it; the next tunnel starts a new
// one. Uninstall calls it before removing ~/.airlock, where the relay's
// socket lives.
func (t *Transport) stopRelay(conn string) {
	t.mu.Lock()
	cl := t.clients[conn+tunnelPool]
	t.mu.Unlock()
	if cl == nil {
		return
	}
	cl.relayMu.Lock()
	r := cl.relay
	cl.relay, cl.relayErr = nil, nil
	cl.relayMu.Unlock()
	if r != nil {
		_ = r.stdin.Close()
		_ = r.sess.Close()
	}
}

// relayFor returns the client's relay, starting it if needed. A failure
// other than ctx's sticks to the client, so later tunnels go straight to
// one channel until the client is replaced.
func (t *Transport) relayFor(ctx context.Context, conn store.Connection, cl *client) (*relayProc, error) {
	cl.relayMu.Lock()
	defer cl.relayMu.Unlock()
	if cl.relay != nil {
		return cl.relay, nil
	}
	if cl.relayErr != nil {
		return nil, cl.relayErr
	}
	r, err := t.startRelay(ctx, conn, cl)
	if err != nil {
		if ctx.Err() == nil {
			cl.relayErr = err
			t.cfg.Log.Warn("tunnel lanes are off for this connection; each tunnel uses one channel",
				"connection", conn.Name, "error", err)
		}
		return nil, err
	}
	cl.relay = r
	go func() {
		// A relay that exits is started again by the next tunnel.
		_ = r.sess.Wait()
		cl.relayMu.Lock()
		if cl.relay == r {
			cl.relay = nil
		}
		cl.relayMu.Unlock()
	}()
	return r, nil
}

func (t *Transport) startRelay(ctx context.Context, conn store.Connection, cl *client) (*relayProc, error) {
	cmd, cleanup, _, _, err := t.place(ctx, conn, cl)
	if err != nil {
		return nil, err
	}
	sess, err := cl.c.NewSession()
	fail := func(err error) (*relayProc, error) {
		if sess != nil {
			_ = sess.Close()
		}
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	if err != nil {
		sess = nil
		return fail(fmt.Errorf("open session: %w", err))
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return fail(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	// A little of the relay's stderr, for error messages.
	stderr := &capbuf.Buffer{Max: 4096}
	sess.Stderr = stderr
	if err := sess.Start(cmd + " relay"); err != nil {
		return fail(fmt.Errorf("start relay: %w", err))
	}
	r := &relayProc{sess: sess, stdin: stdin}
	if _, err := rand.Read(r.secret[:]); err != nil {
		return fail(err)
	}
	if _, err := io.WriteString(stdin, hex.EncodeToString(r.secret[:])+"\n"); err != nil {
		return fail(fmt.Errorf("start relay: %w", err))
	}
	type ready struct {
		socket string
		err    error
	}
	got := make(chan ready, 1)
	go func() {
		br := bufio.NewReader(&markReader{r: stdout})
		l, err := br.ReadString('\n')
		if errors.Is(err, io.EOF) && l == "" {
			got <- ready{err: errors.New("the relay ended before it was ready")}
			return
		}
		var rr protocol.RelayReady
		if err == nil {
			err = json.Unmarshal([]byte(l), &rr)
		}
		if err != nil || rr.V != protocol.Version || rr.Socket == "" {
			got <- ready{err: fmt.Errorf("unreadable relay answer %q", strings.TrimSpace(l))}
			return
		}
		got <- ready{socket: rr.Socket}
		_, _ = io.Copy(io.Discard, br)
	}()
	timer := time.NewTimer(relayStart)
	defer timer.Stop()
	select {
	case g := <-got:
		if g.err != nil {
			if s := strings.TrimSpace(string(stderr.Bytes())); s != "" {
				g.err = fmt.Errorf("%w: %s", g.err, s)
			}
			return fail(g.err)
		}
		r.socket = g.socket
		return r, nil
	case <-timer.C:
		return fail(fmt.Errorf("the relay did not start in %s", relayStart))
	case <-ctx.Done():
		return fail(ctx.Err())
	}
}

// dialLanes opens a striped tunnel: lane 0 on cl, which the caller has
// acquired, the others each on its own pooled client. ok is false when
// lanes are not to be had here; the caller then uses one channel. On
// success the returned conn releases every client, cl included, when
// closed.
func (t *Transport) dialLanes(ctx context.Context, conn store.Connection, cl *client, network, addr, what string) (c net.Conn, ok bool, err error) {
	r, err := t.relayFor(ctx, conn, cl)
	if err != nil {
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		return nil, false, nil
	}
	n := min(t.cfg.TunnelLanes, stripe.MaxLanes)
	clients := make([]*client, n)
	clients[0] = cl
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 1; i < n; i++ {
		wg.Go(func() { clients[i], errs[i] = t.acquireKey(ctx, conn, laneKey(conn.Name, i)) })
	}
	wg.Wait()
	releaseLanes := func() {
		for _, lc := range clients[1:] {
			if lc != nil {
				t.release(lc)
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		releaseLanes()
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		t.cfg.Log.Warn("tunnel lanes: not every lane could connect; this tunnel uses one channel",
			"connection", conn.Name, "error", err)
		return nil, false, nil
	}

	// Open every lane first, so a refusal does not leave the relay
	// waiting for lanes that will never come.
	lanes := make([]io.ReadWriteCloser, n)
	for i := range n {
		wg.Go(func() {
			ch, err := clients[i].c.DialContext(ctx, "unix", r.socket)
			if err == nil {
				lanes[i] = ch
			}
			errs[i] = err
		})
	}
	wg.Wait()
	closeLanes := func() {
		for _, l := range lanes {
			if l != nil {
				_ = l.Close()
			}
		}
	}
	if err := errors.Join(errs...); err != nil {
		closeLanes()
		releaseLanes()
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		var oe *ssh.OpenChannelError
		if errors.As(err, &oe) && oe.Reason == ssh.Prohibited {
			// The server refuses socket forwarding: no lanes on this client.
			cl.relayMu.Lock()
			cl.relayErr = err
			cl.relayMu.Unlock()
		}
		t.cfg.Log.Warn("tunnel lanes: could not reach the relay; this tunnel uses one channel",
			"connection", conn.Name, "error", err)
		return nil, false, nil
	}

	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		closeLanes()
		releaseLanes()
		return nil, true, err
	}
	stop := context.AfterFunc(ctx, closeLanes)
	for i := range n {
		wg.Go(func() {
			h := stripe.Hello{Secret: r.secret, ID: id, Network: network, Addr: addr,
				Lane: uint8(i), Lanes: uint8(n)} //nolint:gosec // n is at most stripe.MaxLanes
			if _, err := h.WriteTo(lanes[i]); err != nil {
				errs[i] = err
				return
			}
			errs[i] = stripe.ReadReply(lanes[i])
		})
	}
	wg.Wait()
	stop()
	if err := errors.Join(errs...); err != nil {
		closeLanes()
		releaseLanes()
		if ctx.Err() != nil {
			return nil, true, ctx.Err()
		}
		var re *stripe.RefusedError
		if errors.As(err, &re) {
			// The relay could not reach the destination: as a refused
			// direct-tcpip channel.
			return nil, true, fmt.Errorf("%w: %s %s: %s", transport.ErrTunnel, conn.Name, what, re.Msg)
		}
		t.cfg.Log.Warn("tunnel lanes: the relay did not answer; this tunnel uses one channel",
			"connection", conn.Name, "error", err)
		return nil, false, nil
	}
	return &tunnelConn{Conn: stripe.New(lanes), lanes: n, done: func() {
		releaseLanes()
		t.release(cl)
	}}, true, nil
}
