package store

import (
	"errors"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
)

func TestOwner(t *testing.T) {
	s := open(t)
	o, err := s.GetOwner()
	if err != nil || o.HasPassword() || !o.PasswordLogin {
		t.Fatalf("fresh owner %+v %v", o, err)
	}
	if _, err := s.UpdateOwner(func(o *Owner) error { o.PasswordHash = "$argon2id$x"; return nil }); err != nil {
		t.Fatal(err)
	}
	// Password login cannot go off without a passkey.
	if _, err := s.UpdateOwner(func(o *Owner) error { o.PasswordLogin = false; return nil }); !errors.Is(err, ErrLastPasskey) {
		t.Fatalf("turned password login off without a passkey: %v", err)
	}
	if err := s.AddPasskey(Passkey{ID: "k1", Name: "laptop", Credential: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPasskey(Passkey{ID: "k1", Name: "again", Credential: []byte(`{}`)}); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate passkey: %v", err)
	}
	if _, err := s.UpdateOwner(func(o *Owner) error { o.PasswordLogin = false; return nil }); err != nil {
		t.Fatal(err)
	}
	// ...and the last passkey cannot go while it is off.
	if err := s.DeletePasskey("k1"); !errors.Is(err, ErrLastPasskey) {
		t.Fatalf("deleted the last passkey: %v", err)
	}
	if err := s.UpdatePasskey("k1", func(p *Passkey) error { p.Name = "work laptop"; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePasskey("k1", func(p *Passkey) error { p.Name = ""; return nil }); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty name: %v", err)
	}
	ps, _ := s.ListPasskeys()
	if len(ps) != 1 || ps[0].Name != "work laptop" {
		t.Fatalf("passkeys %+v", ps)
	}

	if err := s.PutWebSession(WebSession{ID: "s1", LastSeen: time.Now()}, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateOwner(func(o *Owner) error { o.TOTP = &passwd.Sealed{Salt: []byte("x")}; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetFactors(); err != nil {
		t.Fatal(err)
	}
	o, _ = s.GetOwner()
	if o.TOTP != nil || !o.PasswordLogin || o.PasswordHash != "$argon2id$x" {
		t.Fatalf("after reset %+v", o)
	}
	if ps, _ := s.ListPasskeys(); len(ps) != 0 {
		t.Fatalf("passkeys survived reset: %+v", ps)
	}
	if _, err := s.GetWebSession("s1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session survived reset: %v", err)
	}
}

func TestWebSessions(t *testing.T) {
	s := open(t)
	now := time.Now().UTC()
	for i, id := range []string{"old", "a", "b"} {
		ws := WebSession{ID: id, Created: now.Add(time.Duration(i) * time.Minute), LastSeen: now}
		if id == "old" {
			ws.LastSeen = now.Add(-24 * time.Hour)
		}
		if err := s.PutWebSession(ws, now.Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// A put prunes sessions not seen since staleBefore.
	if err := s.PutWebSession(WebSession{ID: "c", Created: now.Add(5 * time.Minute), LastSeen: now}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	ws, _ := s.ListWebSessions()
	if len(ws) != 3 || ws[0].ID != "c" {
		t.Fatalf("sessions %+v", ws)
	}
	if err := s.DeleteWebSessions("a"); err != nil {
		t.Fatal(err)
	}
	if ws, _ := s.ListWebSessions(); len(ws) != 1 || ws[0].ID != "a" {
		t.Fatalf("after delete others %+v", ws)
	}
	if err := s.DeleteWebSessions("", "a"); err != nil {
		t.Fatal(err)
	}
	if ws, _ := s.ListWebSessions(); len(ws) != 0 {
		t.Fatalf("after delete %+v", ws)
	}
}
