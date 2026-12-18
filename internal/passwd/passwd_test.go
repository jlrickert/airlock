package passwd

import (
	"strings"
	"testing"
	"time"
)

// fast keeps tests quick; the format is the same.
var fast = Params{Memory: 64, Time: 1, Threads: 1}

func TestHashVerify(t *testing.T) {
	h, err := Hash("correct horse battery", fast)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("hash %s", h)
	}
	if ok, stale := Verify(h, "correct horse battery", fast); !ok || stale {
		t.Fatalf("verify ok=%v stale=%v", ok, stale)
	}
	if ok, stale := Verify(h, "correct horse battery", Default); !ok || !stale {
		t.Fatalf("other params: ok=%v stale=%v", ok, stale)
	}
	if ok, _ := Verify(h, "wrong horse battery", fast); ok {
		t.Fatal("wrong password accepted")
	}
	for _, bad := range []string{"", "$argon2id$v=19$m=999999999,t=1,p=1$c2FsdA$a2V5", "$bcrypt$x$y$z$w", strings.Replace(h, "t=1", "t=99", 1)} {
		if ok, _ := Verify(bad, "correct horse battery", fast); ok {
			t.Fatalf("malformed hash %q accepted", bad)
		}
	}
	if Check("short") == nil || Check(strings.Repeat("x", 300)) == nil || Check("long enough pw") != nil {
		t.Fatal("password rules")
	}
}

func TestSealOpen(t *testing.T) {
	s, err := Seal("owner password 1", "totp", []byte("JBSWY3DPEHPK3PXP"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open("owner password 1", "totp", s)
	if err != nil || string(got) != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("open %q %v", got, err)
	}
	if _, err := Open("owner password 2", "totp", s); err == nil {
		t.Fatal("opened with the wrong password")
	}
	if _, err := Open("owner password 1", "other", s); err == nil {
		t.Fatal("opened for another purpose")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	for range MaxFailures {
		if !l.Allow("a") {
			t.Fatal("refused too early")
		}
		l.Fail("a")
	}
	if l.Allow("a") {
		t.Fatal("not limited")
	}
	if !l.Allow("b") {
		t.Fatal("other key limited")
	}
	now = now.Add(FailureWindow + time.Second)
	if !l.Allow("a") {
		t.Fatal("still limited after the window")
	}
	l.Fail("a")
	l.Reset("a")
	if !l.Allow("a") {
		t.Fatal("reset did not clear")
	}
}
