package tunnel

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/live"
)

// tcpPair returns two ends of a loopback TCP connection.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	acc := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		acc <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-acc
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// echoTrailer echoes until EOF, then writes "|n" (bytes seen) and closes:
// the trailer only arrives if the half-close got through.
func echoTrailer(c net.Conn) {
	defer c.Close()
	n, _ := io.Copy(c, c)
	fmt.Fprintf(c, "|%d", n)
}

func TestPipeBulkHalfClose(t *testing.T) {
	app, clientEnd := tcpPair(t)
	remoteEnd, service := tcpPair(t)
	go echoTrailer(service)

	res := make(chan Stats, 1)
	go func() { res <- pipe(context.Background(), clientEnd, remoteEnd, pipeOpts{idle: time.Minute}) }()

	const size = 64 << 20
	payload := make([]byte, size)
	_, _ = rand.Read(payload)
	go func() {
		_, _ = app.Write(payload)
		_ = app.(*net.TCPConn).CloseWrite()
	}()
	h := sha256.New()
	n, err := io.Copy(h, app)
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.New()
	want.Write(payload)
	trailer := fmt.Sprintf("|%d", size)
	want.Write([]byte(trailer))
	if n != int64(size+len(trailer)) || !bytes.Equal(h.Sum(nil), want.Sum(nil)) {
		t.Fatalf("got %d bytes with a different checksum, want %d", n, size+len(trailer))
	}
	st := <-res
	if st.Up != size || st.Down != int64(size+len(trailer)) || st.Reason != live.ReasonClosed || st.Err != nil {
		t.Fatalf("stats = %+v", st)
	}
}

func TestPipeLimits(t *testing.T) {
	run := func(o pipeOpts, ctx context.Context) Stats {
		t.Helper()
		_, clientEnd := tcpPair(t)
		remoteEnd, _ := tcpPair(t)
		done := make(chan Stats, 1)
		go func() { done <- pipe(ctx, clientEnd, remoteEnd, o) }()
		select {
		case st := <-done:
			return st
		case <-time.After(5 * time.Second):
			t.Fatal("pipe did not end")
			return Stats{}
		}
	}
	if st := run(pipeOpts{idle: 100 * time.Millisecond}, context.Background()); st.Reason != live.ReasonIdle {
		t.Fatalf("idle: reason = %s", st.Reason)
	}
	if st := run(pipeOpts{idle: time.Minute, deadline: time.Now().Add(100 * time.Millisecond)}, context.Background()); st.Reason != live.ReasonMax {
		t.Fatalf("deadline: reason = %s", st.Reason)
	}
	// A live session that is ended ends its pipe, for the reason given.
	reg := live.New(live.Config{})
	t.Cleanup(func() { _ = reg.Close(context.Background()) })
	sess, _ := reg.Start(live.Tunnel, access.Principal{}, "web-1")
	defer sess.Close()
	time.AfterFunc(50*time.Millisecond, func() { sess.End(live.ReasonRevoked) })
	if st := run(pipeOpts{idle: time.Minute}, sess.Context()); st.Reason != live.ReasonRevoked {
		t.Fatalf("revoked: reason = %s", st.Reason)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if st := run(pipeOpts{idle: time.Minute}, ctx); st.Reason != live.ReasonShutdown {
		t.Fatalf("shutdown: reason = %s", st.Reason)
	}
}

// A destination that cannot half-close ends the tunnel when the other
// side finishes sending.
func TestPipeNoHalfClose(t *testing.T) {
	app, clientEnd := tcpPair(t)
	remoteEnd, service := net.Pipe()
	got := make(chan []byte, 1)
	go func() { b, _ := io.ReadAll(service); got <- b }()
	done := make(chan Stats, 1)
	go func() { done <- pipe(context.Background(), clientEnd, remoteEnd, pipeOpts{idle: time.Minute}) }()
	_, _ = app.Write([]byte("hello"))
	_ = app.(*net.TCPConn).CloseWrite()
	select {
	case st := <-done:
		if st.Up != 5 || st.Reason != live.ReasonClosed {
			t.Fatalf("stats = %+v", st)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("pipe did not end")
	}
	if b := <-got; string(b) != "hello" {
		t.Fatalf("service got %q", b)
	}
}
