package passwd

import (
	"fmt"
	"testing"
	"time"
)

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
