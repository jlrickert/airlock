// Package stripe carries one byte stream over several lanes, so a tunnel is
// not held to one SSH channel's flow-control window (2 MiB a round trip).
// Each side cuts what it writes into numbered frames and sends each on
// whichever lane is free; the other side puts them back in order.
//
// A frame is a 16-byte header (sequence number, payload length, flags) and
// up to MaxFrame bytes. A frame with the FIN flag ends one direction, as a
// TCP half-close. A lane that ends before the FIN has been put in order,
// or that fails, breaks the whole stream: both ends see a Broken error, so
// neither mistakes a cut-off stream for a complete one.
package stripe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"
)

const (
	hdrLen = 16
	// MaxFrame is the largest payload in one frame.
	MaxFrame = 64 << 10
	// MaxLanes bounds the lanes of one stream.
	MaxLanes = 32
	flagFIN  = 1
	// aheadPerLane is how many bytes past the next frame needed the
	// receiver holds per lane: two SSH windows (2 MiB each), so a lane
	// that falls behind does not stall the others at once. Frames are
	// counted by size: a slow source makes small frames.
	aheadPerLane = 4 << 20
	// framesPerLane bounds how many frames the receiver holds per lane,
	// whatever their size.
	framesPerLane = 1024
)

// Broken is the error once any lane has failed or ended early: what was
// put in order may be cut short.
type Broken struct{ Err error }

func (e *Broken) Error() string { return "lanes broken: " + e.Err.Error() }
func (e *Broken) Unwrap() error { return e.Err }

// BrokenStream marks the error for the tunnel pipe, which then resets the
// client's connection instead of ending it in order.
func (e *Broken) BrokenStream() bool { return true }

var errWriteClosed = errors.New("stripe: write after CloseWrite")

var bufs = sync.Pool{New: func() any { b := make([]byte, hdrLen+MaxFrame); return &b }}

type outFrame struct {
	bp *[]byte
	b  []byte // header and payload
}

type inFrame struct {
	bp   *[]byte
	data []byte
	fin  bool
}

// Conn is one stream over lanes. It implements net.Conn without deadlines,
// and CloseWrite.
type Conn struct {
	lanes []io.ReadWriteCloser
	out   chan outFrame
	done  chan struct{}
	once  sync.Once

	wmu     sync.Mutex // serialises Write and CloseWrite
	wseq    uint64
	wclosed bool

	mu      sync.Mutex
	cond    *sync.Cond
	err     error // set once: Broken, or net.ErrClosed after Close
	unsent  int   // frames queued but not yet written to a lane
	pending map[uint64]inFrame
	next    uint64 // next sequence number to read
	cur     inFrame
	off     int
	haveCur bool
	finSeen bool
	eof     bool
	readers int // lane readers still running
	held    int // payload bytes in pending
	ahead   int // bound on held
	frames  int // bound on len(pending)
}

// New joins lanes into one stream. Both ends must pass the same lanes in
// any order; each lane must be a reliable, ordered byte stream (an SSH
// channel or a unix socket).
func New(lanes []io.ReadWriteCloser) *Conn {
	c := &Conn{
		lanes:   lanes,
		out:     make(chan outFrame, 2*len(lanes)),
		done:    make(chan struct{}),
		pending: make(map[uint64]inFrame),
		readers: len(lanes),
		ahead:   aheadPerLane * len(lanes),
		frames:  framesPerLane * len(lanes),
	}
	c.cond = sync.NewCond(&c.mu)
	for _, l := range lanes {
		go c.send(l)
		go c.recv(l)
	}
	return c
}

// Lanes is how many lanes carry the stream.
func (c *Conn) Lanes() int { return len(c.lanes) }

func putHdr(b []byte, seq uint64, n int, flags uint32) {
	binary.BigEndian.PutUint64(b[0:8], seq)
	binary.BigEndian.PutUint32(b[8:12], uint32(n)) //nolint:gosec // n is at most MaxFrame
	binary.BigEndian.PutUint32(b[12:16], flags)
}

// Write cuts p into frames and queues them; it returns once every frame is
// queued, so a slow lane does not hold up the others.
func (c *Conn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return 0, errWriteClosed
	}
	n := 0
	for len(p) > 0 {
		k := min(len(p), MaxFrame)
		bp := bufs.Get().(*[]byte)
		b := (*bp)[:hdrLen+k]
		putHdr(b, c.wseq, k, 0)
		copy(b[hdrLen:], p[:k])
		if err := c.enqueue(bp, b); err != nil {
			return n, err
		}
		c.wseq++
		n += k
		p = p[k:]
	}
	return n, nil
}

// CloseWrite sends FIN after everything written so far and returns once
// all of it is on a lane, so a Close right after cannot cut it off.
func (c *Conn) CloseWrite() error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.wclosed {
		return nil
	}
	c.wclosed = true
	bp := bufs.Get().(*[]byte)
	b := (*bp)[:hdrLen]
	putHdr(b, c.wseq, 0, flagFIN)
	if err := c.enqueue(bp, b); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.err == nil && c.unsent > 0 {
		c.cond.Wait()
	}
	return c.err
}

func (c *Conn) enqueue(bp *[]byte, b []byte) error {
	c.mu.Lock()
	if c.err != nil {
		err := c.err
		c.mu.Unlock()
		bufs.Put(bp)
		return err
	}
	c.unsent++
	c.mu.Unlock()
	select {
	case c.out <- outFrame{bp: bp, b: b}:
		return nil
	case <-c.done:
		bufs.Put(bp)
		return c.failure()
	}
}

// send writes queued frames to one lane; free lanes take the next frame,
// so faster lanes carry more.
func (c *Conn) send(lane io.Writer) {
	for {
		select {
		case f := <-c.out:
			_, err := lane.Write(f.b)
			bufs.Put(f.bp)
			if err != nil {
				c.fail(fmt.Errorf("write: %w", err))
				return
			}
			c.mu.Lock()
			c.unsent--
			if c.unsent == 0 {
				c.cond.Broadcast()
			}
			c.mu.Unlock()
		case <-c.done:
			return
		}
	}
}

// recv reads frames from one lane into the reorder buffer. It waits while
// the buffer is full, unless its frame is the next one needed; that cannot
// deadlock, because frames on a lane come in order, so the needed frame is
// always the next on some lane, whose reader then does not wait.
func (c *Conn) recv(lane io.Reader) {
	defer c.readerDone()
	hdr := make([]byte, hdrLen)
	for {
		if _, err := io.ReadFull(lane, hdr); err != nil {
			if !errors.Is(err, io.EOF) {
				c.fail(fmt.Errorf("read: %w", err))
			}
			// A clean end: whether the stream was complete is decided
			// once every lane has ended.
			return
		}
		seq := binary.BigEndian.Uint64(hdr[0:8])
		n := binary.BigEndian.Uint32(hdr[8:12])
		fin := binary.BigEndian.Uint32(hdr[12:16])&flagFIN != 0
		if n > MaxFrame || (fin && n != 0) {
			c.fail(fmt.Errorf("bad frame header"))
			return
		}
		bp := bufs.Get().(*[]byte)
		data := (*bp)[:n]
		if _, err := io.ReadFull(lane, data); err != nil {
			bufs.Put(bp)
			c.fail(fmt.Errorf("read: %w", err))
			return
		}
		c.mu.Lock()
		for c.err == nil && seq != c.next && (c.held+int(n) > c.ahead || len(c.pending) >= c.frames) {
			c.cond.Wait()
		}
		if c.err != nil {
			c.mu.Unlock()
			bufs.Put(bp)
			return
		}
		if _, dup := c.pending[seq]; dup || seq < c.next || (c.finSeen && fin) {
			c.mu.Unlock()
			bufs.Put(bp)
			c.fail(fmt.Errorf("frame %d out of place", seq))
			return
		}
		c.pending[seq] = inFrame{bp: bp, data: data, fin: fin}
		c.held += int(n)
		if fin {
			c.finSeen = true
		}
		c.cond.Broadcast()
		c.mu.Unlock()
	}
}

func (c *Conn) readerDone() {
	c.mu.Lock()
	c.readers--
	c.cond.Broadcast()
	c.mu.Unlock()
}

// Read returns the stream's bytes in order, io.EOF after the peer's FIN.
func (c *Conn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for {
		if c.eof {
			return 0, io.EOF
		}
		if c.err != nil {
			return 0, c.err
		}
		if !c.haveCur {
			if f, ok := c.pending[c.next]; ok {
				delete(c.pending, c.next)
				c.held -= len(f.data)
				c.cond.Broadcast()
				if f.fin {
					bufs.Put(f.bp)
					c.eof = true
					return 0, io.EOF
				}
				c.cur, c.off, c.haveCur = f, 0, true
			}
		}
		if c.haveCur {
			n := copy(p, c.cur.data[c.off:])
			c.off += n
			if c.off == len(c.cur.data) {
				bufs.Put(c.cur.bp)
				c.cur, c.haveCur = inFrame{}, false
				c.next++
			}
			return n, nil
		}
		if c.readers == 0 {
			// Every lane has ended and the next frame never came.
			c.failLocked(errors.New("the lanes ended before the stream did"))
			return 0, c.err
		}
		c.cond.Wait()
	}
}

func (c *Conn) failure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err == nil {
		return net.ErrClosed
	}
	return c.err
}

// fail breaks the stream and closes every lane, so the peer sees it too.
func (c *Conn) fail(err error) {
	c.mu.Lock()
	c.failLocked(err)
	c.mu.Unlock()
}

func (c *Conn) failLocked(err error) {
	if c.err == nil {
		c.err = &Broken{Err: err}
	}
	c.cond.Broadcast()
	c.shut()
}

// Close ends the stream at once. If both directions have not sent and put
// in order their FIN, the peer sees a Broken stream.
func (c *Conn) Close() error {
	c.mu.Lock()
	if c.err == nil {
		c.err = net.ErrClosed
	}
	c.cond.Broadcast()
	c.shut()
	c.mu.Unlock()
	return nil
}

func (c *Conn) shut() {
	c.once.Do(func() {
		close(c.done)
		for _, l := range c.lanes {
			_ = l.Close()
		}
	})
}

type addr struct{}

func (addr) Network() string { return "stripe" }
func (addr) String() string  { return "stripe" }

// LocalAddr implements net.Conn.
func (c *Conn) LocalAddr() net.Addr { return addr{} }

// RemoteAddr implements net.Conn.
func (c *Conn) RemoteAddr() net.Addr { return addr{} }

// SetDeadline implements net.Conn; lanes have no deadlines.
func (c *Conn) SetDeadline(time.Time) error { return os.ErrNoDeadline }

// SetReadDeadline implements net.Conn; lanes have no deadlines.
func (c *Conn) SetReadDeadline(time.Time) error { return os.ErrNoDeadline }

// SetWriteDeadline implements net.Conn; lanes have no deadlines.
func (c *Conn) SetWriteDeadline(time.Time) error { return os.ErrNoDeadline }
