package live

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
)

func principal() access.Principal {
	return access.Principal{Actor: audit.Actor{Name: "laptop"}}
}

func TestLimits(t *testing.T) {
	r := New(Config{})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	r.Limit(Tunnel, 1)
	a, ok := r.Start(Tunnel, principal(), "web-1")
	if !ok {
		t.Fatal("first tunnel refused")
	}
	if _, ok := r.Start(Tunnel, principal(), "web-1"); ok {
		t.Fatal("a second tunnel on web-1 got past the limit")
	}
	// Other connections have their own counts.
	b, ok := r.Start(Tunnel, principal(), "web-2")
	if !ok {
		t.Fatal("web-2 refused")
	}
	if got := r.Active(Tunnel); got["web-1"] != 1 || got["web-2"] != 1 {
		t.Fatalf("active %v", got)
	}
	a.Close()
	a.Close() // twice is harmless
	d, ok := r.Start(Tunnel, principal(), "web-1")
	if !ok {
		t.Fatal("slot not freed")
	}
	d.Close()
	b.Close()
}

// A tunnel whose principal stops passing is ended as revoked.
func TestCheckRevokesTunnel(t *testing.T) {
	r := New(Config{Every: time.Hour})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	var ok atomic.Bool
	ok.Store(true)
	tun, _ := r.Start(Tunnel, principal().With(ok.Load), "web-1")
	// Closed before r, so a failed check fails instead of r.Close waiting.
	t.Cleanup(tun.Close)
	r.Check()
	time.Sleep(50 * time.Millisecond)
	if tun.Reason() != "" {
		t.Fatal("ended while still allowed")
	}
	ok.Store(false)
	r.Check()
	select {
	case <-tun.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked tunnel stayed open")
	}
	if tun.Reason() != ReasonRevoked {
		t.Fatalf("reason %q", tun.Reason())
	}
}

// Close ends everything as shut down, refuses new sessions and waits.
func TestClose(t *testing.T) {
	r := New(Config{})
	s, _ := r.Start(Tunnel, principal(), "web-1")
	closed := make(chan struct{})
	go func() {
		<-s.Context().Done()
		time.Sleep(50 * time.Millisecond)
		s.Close()
		close(closed)
	}()
	if err := r.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-closed:
	default:
		t.Fatal("Close returned before the session closed")
	}
	if s.Reason() != ReasonShutdown {
		t.Fatalf("reason %q", s.Reason())
	}
	if _, ok := r.Start(Tunnel, principal(), "web-1"); ok {
		t.Fatal("started a session after Close")
	}
	// A session that never closes makes Close give up with ctx.
	r2 := New(Config{})
	_, _ = r2.Start(Tunnel, principal(), "web-1")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := r2.Close(ctx); err == nil {
		t.Fatal("Close waited past its context")
	}
}
