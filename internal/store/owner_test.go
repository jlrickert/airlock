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
	if err != nil || o.HasPassword() {
		t.Fatalf("fresh owner %+v %v", o, err)
	}
	if _, err := s.UpdateOwner(func(o *Owner) error { o.PasswordHash = "$argon2id$x"; return nil }); err != nil {
		t.Fatal(err)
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
	if o.TOTP != nil || o.PasswordHash != "$argon2id$x" {
		t.Fatalf("after reset %+v", o)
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
