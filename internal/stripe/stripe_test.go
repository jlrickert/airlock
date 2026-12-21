package stripe

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"sync"
	"testing"
	"time"
)

// lanePairs returns n connected loopback TCP pairs: kernel buffers, like a
// real channel, and the two ends' lanes in different orders.
func lanePairs(t *testing.T, n int, jitter time.Duration) (left, right []io.ReadWriteCloser) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for range n {
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { a.Close(); b.Close() })
		left = append(left, jittery(a, jitter))
		right = append([]io.ReadWriteCloser{jittery(b, jitter)}, right...)
	}
	return left, right
}

// jittery delays each write by up to d, so frames on different lanes
// arrive out of order.
func jittery(c net.Conn, d time.Duration) io.ReadWriteCloser {
	if d == 0 {
		return c
	}
	return &jitterConn{Conn: c, d: d}
}

type jitterConn struct {
	net.Conn
	d time.Duration
}

func (j *jitterConn) Write(p []byte) (int, error) {
	time.Sleep(time.Duration(mrand.Int64N(int64(j.d))))
	return j.Conn.Write(p)
}

func random(t *testing.T, n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// writeAll writes data in uneven pieces, then half-closes.
func writeAll(c *Conn, data []byte) error {
	for len(data) > 0 {
		k := min(len(data), 1+mrand.IntN(3*MaxFrame))
		if _, err := c.Write(data[:k]); err != nil {
			return err
		}
		data = data[k:]
	}
	return c.CloseWrite()
}

func TestRoundTrip(t *testing.T) {
	for _, n := range []int{1, 2, 5, 16} {
		left, right := lanePairs(t, n, time.Millisecond)
		a, b := New(left), New(right)
		up, down := random(t, 3<<20+17), random(t, 1<<20+5)
		var wg sync.WaitGroup
		var gotUp, gotDown []byte
		var errs [4]error
		wg.Add(4)
		go func() { defer wg.Done(); errs[0] = writeAll(a, up) }()
		go func() { defer wg.Done(); errs[1] = writeAll(b, down) }()
		go func() { defer wg.Done(); gotUp, errs[2] = io.ReadAll(b) }()
		go func() { defer wg.Done(); gotDown, errs[3] = io.ReadAll(a) }()
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("%d lanes: step %d: %v", n, i, err)
			}
		}
		if !bytes.Equal(gotUp, up) || !bytes.Equal(gotDown, down) {
			t.Fatalf("%d lanes: got %d and %d bytes, want %d and %d", n, len(gotUp), len(gotDown), len(up), len(down))
		}
		if a.Lanes() != n {
			t.Errorf("Lanes() = %d, want %d", a.Lanes(), n)
		}
		a.Close()
		b.Close()
	}
}

func TestHalfClose(t *testing.T) {
	left, right := lanePairs(t, 3, 0)
	a, b := New(left), New(right)
	defer a.Close()
	defer b.Close()
	if _, err := a.Write([]byte("query")); err != nil {
		t.Fatal(err)
	}
	if err := a.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Write([]byte("more")); !errors.Is(err, errWriteClosed) {
		t.Errorf("write after CloseWrite: %v", err)
	}
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "query" {
		t.Fatalf("b read %q, %v", got, err)
	}
	// The other direction still works after one side's FIN.
	if _, err := b.Write([]byte("answer")); err != nil {
		t.Fatal(err)
	}
	if err := b.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err = io.ReadAll(a)
	if err != nil || string(got) != "answer" {
		t.Fatalf("a read %q, %v", got, err)
	}
}

func isBroken(err error) bool {
	var b interface{ BrokenStream() bool }
	return errors.As(err, &b) && b.BrokenStream()
}

func TestLaneFailureBreaksBothEnds(t *testing.T) {
	left, right := lanePairs(t, 4, 0)
	a, b := New(left), New(right)
	defer a.Close()
	defer b.Close()
	go func() {
		for {
			if _, err := a.Write(make([]byte, MaxFrame)); err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 1<<20)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatal(err)
	}
	// One lane's connection fails under the stream.
	_ = right[2].Close()
	var err error
	for err == nil {
		_, err = b.Read(buf)
	}
	if !isBroken(err) {
		t.Errorf("b: %v, want a broken stream", err)
	}
	for err = nil; err == nil; {
		_, err = a.Read(buf)
	}
	if !isBroken(err) {
		t.Errorf("a: %v, want a broken stream", err)
	}
}

func TestCloseWithoutFINIsBroken(t *testing.T) {
	left, right := lanePairs(t, 2, 0)
	a, b := New(left), New(right)
	defer b.Close()
	if _, err := a.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 7)
	if _, err := io.ReadFull(b, buf); err != nil {
		t.Fatal(err)
	}
	a.Close()
	_, err := b.Read(buf)
	if !isBroken(err) {
		t.Fatalf("read after the peer closed without FIN: %v, want broken", err)
	}
	if _, err := a.Read(buf); !errors.Is(err, net.ErrClosed) {
		t.Errorf("read after Close: %v", err)
	}
}

func TestReorderBufferIsBounded(t *testing.T) {
	left, right := lanePairs(t, 4, 0)
	a, b := New(left), New(right)
	defer a.Close()
	defer b.Close()
	go func() {
		for {
			if _, err := a.Write(make([]byte, MaxFrame)); err != nil {
				return
			}
		}
	}()
	// b never reads: its lane readers must stop at the bound, not buffer
	// everything a sends.
	time.Sleep(500 * time.Millisecond)
	b.mu.Lock()
	held, frames := b.held, len(b.pending)
	b.mu.Unlock()
	// The next frame needed is always taken, so the bound may be passed
	// by one frame.
	if held > b.ahead+MaxFrame || frames > b.frames+1 {
		t.Errorf("holding %d bytes in %d frames, bounds %d and %d", held, frames, b.ahead, b.frames)
	}
	if held == 0 {
		t.Error("nothing arrived")
	}
}

func TestReorderBufferBoundsSmallFrames(t *testing.T) {
	left, right := lanePairs(t, 2, 0)
	a, b := New(left), New(right)
	defer a.Close()
	defer b.Close()
	go func() {
		for {
			if _, err := a.Write([]byte("x")); err != nil {
				return
			}
		}
	}()
	time.Sleep(500 * time.Millisecond)
	b.mu.Lock()
	frames := len(b.pending)
	b.mu.Unlock()
	if frames > b.frames+1 {
		t.Errorf("holding %d one-byte frames, bound %d", frames, b.frames)
	}
}

func TestHello(t *testing.T) {
	h := Hello{Lane: 3, Lanes: 8, Network: "tcp", Addr: "127.0.0.1:5432"}
	copy(h.Secret[:], random(t, SecretLen))
	copy(h.ID[:], random(t, 16))
	var buf bytes.Buffer
	if _, err := h.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	got, err := ReadHello(&buf)
	if err != nil || got != h {
		t.Fatalf("got %+v, %v; want %+v", got, err, h)
	}
	for name, mod := range map[string]func(*Hello){
		"lane past count": func(h *Hello) { h.Lane = 8 },
		"no lanes":        func(h *Hello) { h.Lanes, h.Lane = 0, 0 },
		"too many lanes":  func(h *Hello) { h.Lanes = MaxLanes + 1 },
	} {
		bad := h
		mod(&bad)
		buf.Reset()
		_, _ = bad.WriteTo(&buf)
		if _, err := ReadHello(&buf); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadHello(bytes.NewReader([]byte("GET / HTTP/1.1\r\n\r\n" + string(make([]byte, 64))))); err == nil {
		t.Error("a stray connection was taken for a lane")
	}

	buf.Reset()
	if err := WriteReply(&buf, ""); err != nil {
		t.Fatal(err)
	}
	if err := ReadReply(&buf); err != nil {
		t.Errorf("ok reply: %v", err)
	}
	_ = WriteReply(&buf, "dial tcp 127.0.0.1:5432: connection refused")
	var re *RefusedError
	if err := ReadReply(&buf); !errors.As(err, &re) || re.Msg != "dial tcp 127.0.0.1:5432: connection refused" {
		t.Errorf("refusal: %v", err)
	}
}
