package live

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/wire"
)

func principal(login string) access.Principal {
	return access.Principal{Actor: audit.Actor{Name: "laptop", Kind: access.KindSSHKey, Via: audit.ViaSSH, Login: login}}
}

func TestLimits(t *testing.T) {
	r := New(Config{})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	r.Limit(Tunnel, 1)
	a, ok := r.Start(Tunnel, principal(""), "web-1")
	if !ok {
		t.Fatal("first tunnel refused")
	}
	if _, ok := r.Start(Tunnel, principal(""), "web-1"); ok {
		t.Fatal("a second tunnel on web-1 got past the limit")
	}
	// Other connections and classes have their own counts.
	b, ok := r.Start(Tunnel, principal(""), "web-2")
	if !ok {
		t.Fatal("web-2 refused")
	}
	c, ok := r.Start(Login, principal(""), "web-1")
	if !ok {
		t.Fatal("a login counted against the tunnel limit")
	}
	if got := r.Active(Tunnel); got["web-1"] != 1 || got["web-2"] != 1 {
		t.Fatalf("active %v", got)
	}
	a.Close()
	a.Close() // twice is harmless
	d, ok := r.Start(Tunnel, principal(""), "web-1")
	if !ok {
		t.Fatal("slot not freed")
	}
	d.Close()
	b.Close()
	c.Close()
}

// Ending a login ends what is open on it, and only that.
func TestEndTakesChildren(t *testing.T) {
	r := New(Config{})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	login, _ := r.Start(Login, principal("ssh_1"), "web-1")
	login.Open("ssh_1", func() any { return wire.LoginInfo{ID: "ssh_1"} })
	tun, _ := r.Start(Tunnel, principal("ssh_1"), "web-1")
	tun.Open("tun_1", func() any { return wire.TunnelInfo{ID: "tun_1", Parent: "ssh_1"} })
	sh, _ := r.Start(Shell, principal("ssh_1"), "web-1")
	sh.Open("rec_1", func() any { return wire.ShellInfo{ID: "rec_1", Parent: "ssh_1"} })
	other, _ := r.Start(Tunnel, principal("ssh_2"), "web-1")
	other.Open("tun_2", func() any { return wire.TunnelInfo{ID: "tun_2", Parent: "ssh_2"} })

	if l := r.Logins(); len(l) != 1 || l[0].Tunnels != 1 || l[0].Shells != 1 {
		t.Fatalf("logins %+v", l)
	}
	for _, c := range []struct {
		class Class
		id    string
	}{{Login, "tun_1"}, {Tunnel, "nope"}, {Login, ""}} {
		if _, ok := r.End(c.class, c.id, ReasonEnded); ok {
			t.Fatalf("End matched %s %q", c.class, c.id)
		}
	}
	if conn, ok := r.End(Login, "ssh_1", ReasonEnded); !ok || conn != "web-1" {
		t.Fatalf("End: %q %v", conn, ok)
	}
	for _, s := range []*Session{login, tun, sh} {
		if s.Reason() != ReasonEnded {
			t.Fatalf("%s: reason %q", s.ID(), s.Reason())
		}
	}
	if other.Reason() != "" {
		t.Fatal("another login's tunnel was ended")
	}
	// The first reason stands.
	tun.End(ReasonIdle)
	if tun.Reason() != ReasonEnded {
		t.Fatalf("reason became %q", tun.Reason())
	}
	for _, s := range []*Session{login, tun, sh, other} {
		s.Close()
	}
	if len(r.Tunnels())+len(r.Shells())+len(r.Logins()) != 0 {
		t.Fatal("closed sessions still listed")
	}
}

// A tunnel whose principal stops passing is ended as revoked.
func TestCheckRevokesTunnel(t *testing.T) {
	r := New(Config{Every: time.Hour})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	var ok atomic.Bool
	ok.Store(true)
	tun, _ := r.Start(Tunnel, principal("").With(ok.Load), "web-1")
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

// A login whose principal stops passing is ended as revoked, with what is
// open on it.
func TestCheckRevokes(t *testing.T) {
	r := New(Config{Every: time.Hour})
	t.Cleanup(func() { _ = r.Close(context.Background()) })
	var ok atomic.Bool
	ok.Store(true)
	who := principal("ssh_1").With(ok.Load)
	login, _ := r.Start(Login, who, "web-1")
	tun, _ := r.Start(Tunnel, principal("ssh_1"), "web-1")
	// Closed before r, so a failed check fails instead of r.Close waiting.
	t.Cleanup(func() { login.Close(); tun.Close() })
	r.Check()
	time.Sleep(50 * time.Millisecond)
	if login.Reason() != "" {
		t.Fatal("ended while still allowed")
	}
	ok.Store(false)
	r.Check()
	select {
	case <-tun.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked login's tunnel stayed open")
	}
	select {
	case <-login.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the revoked login stayed open")
	}
	if login.Reason() != ReasonRevoked || tun.Reason() != ReasonRevoked {
		t.Fatalf("reasons: login %q, tunnel %q", login.Reason(), tun.Reason())
	}
}

// Close ends everything as shut down, refuses new sessions and waits.
func TestClose(t *testing.T) {
	r := New(Config{})
	s, _ := r.Start(Tunnel, principal(""), "web-1")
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
	if _, ok := r.Start(Tunnel, principal(""), "web-1"); ok {
		t.Fatal("started a session after Close")
	}
	// A session that never closes makes Close give up with ctx.
	r2 := New(Config{})
	_, _ = r2.Start(Tunnel, principal(""), "web-1")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := r2.Close(ctx); err == nil {
		t.Fatal("Close waited past its context")
	}
}
