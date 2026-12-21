package tunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// bufSize is each direction's copy buffer. Large buffers keep bulk
// transfers (database dumps) moving with fewer system calls.
const bufSize = 256 << 10

var bufs = sync.Pool{New: func() any { b := make([]byte, bufSize); return &b }}

// Stats describe a finished tunnel.
type Stats struct {
	// Up counts bytes from the client to the server; Down the reverse.
	Up, Down int64
	Reason   string
	Err      error
	Duration time.Duration
}

// pipeOpts bound one pipe.
type pipeOpts struct {
	idle     time.Duration
	deadline time.Time
	// tick is how often idle is checked. Default from idle.
	tick time.Duration
	// up, down and last, when set, receive the live byte counts and the
	// time traffic last moved (unix nanoseconds), for listing open tunnels.
	up, down, last *atomic.Int64
}

// pipe copies client↔remote until both directions finish, one fails, a
// limit ends it, or ctx (a live session's) is done, then closes both. An EOF from one side is passed on as
// a half-close where the other side supports it, so a dump streamed into
// a restore ends cleanly.
func pipe(ctx context.Context, client, remote io.ReadWriteCloser, o pipeOpts) Stats {
	start := time.Now()
	up, down, last := o.up, o.down, o.last
	if up == nil {
		up = new(atomic.Int64)
	}
	if down == nil {
		down = new(atomic.Int64)
	}
	if last == nil {
		last = new(atomic.Int64)
	}
	last.Store(start.UnixNano())

	var once sync.Once
	var st Stats
	closeAll := func(reason string, err error) {
		once.Do(func() {
			st.Reason, st.Err = reason, err
			var failed transport.BrokenStream
			if errors.As(err, &failed) && failed.BrokenStream() {
				// The far end failed mid-stream: break the client's
				// connection, so it does not take a cut-off stream for
				// a complete one.
				abort(client)
			}
			_ = client.Close()
			_ = remote.Close()
		})
	}

	done := make(chan error, 2)
	half := func(dst, src io.ReadWriteCloser, n *atomic.Int64) {
		bp := bufs.Get().(*[]byte)
		defer bufs.Put(bp)
		_, err := io.CopyBuffer(writerOnly{dst}, &counter{r: src, n: n, last: last}, *bp)
		if err == nil {
			if cw, ok := dst.(wire.CloseWriter); ok {
				_ = cw.CloseWrite()
			} else {
				// No half-close: this direction is over, so is the tunnel.
				err = io.EOF
			}
		}
		done <- err
	}
	go half(remote, client, up)
	go half(client, remote, down)

	tick := o.tick
	if tick <= 0 {
		tick = min(max(o.idle/4, 10*time.Millisecond), 15*time.Second)
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()
	var deadline <-chan time.Time
	if !o.deadline.IsZero() {
		t := time.NewTimer(time.Until(o.deadline))
		defer t.Stop()
		deadline = t.C
	}
	ctxDone := ctx.Done()

	for pending := 2; pending > 0; {
		select {
		case err := <-done:
			pending--
			switch {
			case err == nil:
			case errors.Is(err, io.EOF):
				closeAll(live.ReasonClosed, nil)
			default:
				closeAll(live.ReasonError, err)
			}
		case <-ticker.C:
			if o.idle > 0 && time.Since(time.Unix(0, last.Load())) >= o.idle {
				closeAll(live.ReasonIdle, nil)
			}
		case <-deadline:
			deadline = nil
			closeAll(live.ReasonMax, nil)
		case <-ctxDone:
			ctxDone = nil
			if why := live.Reason(ctx); why != "" {
				closeAll(why, nil)
			} else {
				closeAll(live.ReasonShutdown, nil)
			}
		}
	}
	closeAll(live.ReasonClosed, nil)
	st.Up, st.Down = up.Load(), down.Load()
	st.Duration = time.Since(start)
	return st
}

// counter counts bytes read and records when traffic last moved.
type counter struct {
	r    io.Reader
	n    *atomic.Int64
	last *atomic.Int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.n.Add(int64(n))
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// writerOnly hides ReaderFrom so io.CopyBuffer uses the pipe's buffer.
type writerOnly struct{ w io.Writer }

func (w writerOnly) Write(p []byte) (int, error) { return w.w.Write(p) }

// abort makes closing c look like a failure to its peer where it can: a
// TCP reset in place of an orderly end, and no TLS close_notify.
func abort(c io.Closer) {
	for {
		switch v := c.(type) {
		case *tls.Conn:
			nc := v.NetConn()
			abort(nc)
			_ = nc.Close()
			return
		case *net.TCPConn:
			_ = v.SetLinger(0)
		case interface{ NetConn() net.Conn }:
			// A wrapper, such as the one that replays early bytes.
			c = v.NetConn()
			continue
		}
		return
	}
}
