package access

import (
	"errors"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestGrants(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	changed := 0
	g := &Grants{Now: func() time.Time { return now }, Changed: func() { changed++ }}
	tok := store.Token{Name: "cli-1", Kind: store.TokenCLI}
	secret, gr, err := g.Issue(tok, wire.Grant{Connection: "web-1", Port: 5432, Entry: "stdio", Expires: now.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) < 40 || secret[:4] != GrantPrefix || gr.ID == "" || gr.Token != "cli-1" || gr.Entry != "stdio" {
		t.Fatalf("grant = %q %+v", secret, gr)
	}
	got, ok := g.lookup(secret)
	if !ok || got.Connection != "web-1" || got.Port != 5432 {
		t.Fatalf("lookup = %+v %v", got, ok)
	}
	if _, ok := g.lookup(secret + "x"); ok {
		t.Fatal("wrong secret found a grant")
	}
	if !g.live(gr.ID) || len(g.List()) != 1 {
		t.Fatal("grant not live")
	}
	now = now.Add(time.Hour)
	if _, ok := g.lookup(secret); ok || g.live(gr.ID) {
		t.Fatal("expired grant still usable")
	}

	_, gr2, _ := g.Issue(tok, wire.Grant{Connection: "web-1", Port: 5432, Expires: now.Add(time.Hour)})
	if got, ok := g.Revoke(gr2.ID); !ok || got.Connection != "web-1" {
		t.Fatalf("revoke: %+v %v", got, ok)
	}
	if _, ok := g.Revoke(gr2.ID); ok || g.live(gr2.ID) {
		t.Fatal("revoked twice")
	}
	if changed != 1 {
		t.Fatalf("Changed called %d times, want once for the one grant revoked", changed)
	}

	for i := range maxGrants {
		if _, _, err := g.Issue(tok, wire.Grant{Connection: "web-1", Port: 1 + i, Expires: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := g.Issue(tok, wire.Grant{Connection: "web-1", Port: 1, Expires: now.Add(time.Hour)}); !errors.Is(err, ErrFull) {
		t.Fatalf("err = %v, want ErrFull", err)
	}
}

// A grant is for exactly one destination.
func TestGrantCovers(t *testing.T) {
	port := &grant{Grant: wire.Grant{Connection: "web-1", Port: 5432}}
	svc := &grant{Grant: wire.Grant{Connection: "web-1", Service: "db", Port: 5432}}
	shell := &grant{Grant: wire.Grant{Connection: "web-1"}, shell: true}
	for _, tc := range []struct {
		name string
		g    *grant
		act  Action
		want bool
	}{
		{"its port", port, Action{Connection: "web-1", Port: 5432}, true},
		{"another port", port, Action{Connection: "web-1", Port: 6379}, false},
		{"another connection", port, Action{Connection: "web-2", Port: 5432}, false},
		{"a service at its port", port, Action{Connection: "web-1", Service: "db"}, false},
		{"a shell", port, Action{Connection: "web-1", Shell: true}, false},
		{"its service", svc, Action{Connection: "web-1", Service: "db"}, true},
		{"another service", svc, Action{Connection: "web-1", Service: "cache"}, false},
		{"its service's port, bare", svc, Action{Connection: "web-1", Port: 5432}, false},
		{"shell pass, a shell", shell, Action{Connection: "web-1", Shell: true}, true},
		{"shell pass, a port", shell, Action{Connection: "web-1", Port: 5432}, false},
		{"shell pass, elsewhere", shell, Action{Connection: "web-2", Shell: true}, false},
		{"a login", port, Action{Connection: "web-1", Reach: true}, false},
	} {
		if got := tc.g.covers(tc.act); got != tc.want {
			t.Errorf("%s: covers = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestPasses(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	p := &Passes{Now: func() time.Time { return now }}
	tok := store.Token{Name: "cli-1", Kind: store.TokenCLI}
	secret, pass, err := p.Issue(tok, "web-1", now.Add(time.Minute))
	if err != nil || pass.ID == "" || pass.Token != "cli-1" || pass.Subject != "web-1" {
		t.Fatalf("pass = %+v, %v", pass, err)
	}
	if _, ok := p.Take(secret + "x"); ok {
		t.Fatal("wrong secret took a pass")
	}
	if got, ok := p.Take(secret); !ok || got.ID != pass.ID {
		t.Fatalf("take = %+v %v", got, ok)
	}
	if _, ok := p.Take(secret); ok {
		t.Fatal("a pass was good twice")
	}
	secret, _, _ = p.Issue(tok, "web-1", now.Add(time.Minute))
	now = now.Add(time.Minute)
	if _, ok := p.Take(secret); ok {
		t.Fatal("an expired pass was taken")
	}
}
