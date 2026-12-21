package passwd

import (
	"fmt"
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

func TestLimiterKeys(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7":                 "192.0.2.7",
		"::ffff:192.0.2.7":          "192.0.2.7",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"vault:2001:db8:1:2:bbbb::": "vault:2001:db8:1:2::/64",
		"key:192.0.2.7":             "key:192.0.2.7",
		"totp":                      "totp",
		"fe80::1%eth0":              "fe80::/64",
	} {
		if got := Key(in); got != want {
			t.Errorf("Key(%q) = %q, want %q", in, got, want)
		}
	}
	// One /64 shares a budget.
	l := NewLimiter(nil)
	for i := range MaxFailures {
		l.Fail(fmt.Sprintf("2001:db8::%x", i+1))
	}
	if l.Allow("2001:db8::ffff") {
		t.Fatal("another address in the same /64 was not limited")
	}
	if !l.Allow("2001:db8:0:1::1") {
		t.Fatal("another /64 was limited")
	}
}

// A flood of keys must not reset anyone's lockout.
func TestLimiterFull(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	l := NewLimiter(func() time.Time { return now })
	for range MaxFailures {
		l.Fail("victim-locked")
	}
	for i := range limiterCap + 50 {
		l.Fail(fmt.Sprintf("flood-%d", i))
	}
	if len(l.seen) > limiterCap {
		t.Fatalf("table grew to %d", len(l.seen))
	}
	locked := 0
	if !l.Allow("victim-locked") {
		locked++
	}
	// At most one entry is dropped to make room for the shared bucket.
	if locked == 0 && l.seen["victim-locked"] != nil {
		t.Fatal("lockout lifted while still recorded")
	}
	// Newcomers share the overflow bucket, which the flood has used up.
	if l.Allow("newcomer") {
		t.Fatal("newcomer allowed past a used-up overflow bucket")
	}
	now = now.Add(FailureWindow + time.Second)
	if !l.Allow("newcomer") {
		t.Fatal("overflow did not expire")
	}
}

func TestLimiterMax(t *testing.T) {
	l := NewLimiterMax(nil, 2)
	l.Fail("k")
	if !l.Allow("k") {
		t.Fatal("refused after one")
	}
	l.Fail("k")
	if l.Allow("k") {
		t.Fatal("allowed past max")
	}
}
