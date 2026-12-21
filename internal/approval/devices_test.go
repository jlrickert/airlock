package approval

import (
	"errors"
	"regexp"
	"sync"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newDevices() (*Devices, *clock) {
	c := &clock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	return &Devices{Now: c.now}, c
}

func mintOnce(_ *testing.T, calls *int) func(Device) (string, time.Time, error) {
	return func(Device) (string, time.Time, error) {
		*calls++
		return "alc_secret", time.Date(2026, 12, 18, 22, 0, 0, 0, time.UTC), nil
	}
}

func TestDeviceCodes(t *testing.T) {
	d, _ := newDevices()
	code, dev, interval, err := d.Start("  my\x00 laptop  ", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(code) < 40 || interval != DeviceInterval {
		t.Fatalf("device code %q interval %v", code, interval)
	}
	if !regexp.MustCompile(`^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$`).MatchString(dev.UserCode) {
		t.Fatalf("user code %q", dev.UserCode)
	}
	if dev.Client != "my laptop" || dev.Addr != "192.0.2.1" {
		t.Fatalf("device %+v", dev)
	}
	// Typed codes are forgiving about case and separators.
	typed := dev.UserCode[:2] + " " + dev.UserCode[2:4] + dev.UserCode[5:]
	got, ok := d.Lookup(typed)
	if !ok || got.UserCode != dev.UserCode {
		t.Fatalf("lookup %q: %+v %v", typed, got, ok)
	}
	if _, ok := d.Lookup("BCDF-GHJ"); ok {
		t.Fatal("short code found")
	}
	if NormalizeUserCode("bcdf-ghjk") != "BCDF-GHJK" || NormalizeUserCode("AEIO-UBCD") != "" {
		t.Fatal("normalize")
	}
	if d.Pending() != 1 {
		t.Fatalf("pending = %d", d.Pending())
	}
}

func TestDevicePollApprove(t *testing.T) {
	d, c := newDevices()
	code, dev, _, _ := d.Start("cli", "192.0.2.1")
	var mints int
	mint := mintOnce(t, &mints)

	if out, _, _, _ := d.Poll(code, mint); out != Pending {
		t.Fatalf("first poll = %q", out)
	}
	c.add(time.Second)
	if out, _, _, _ := d.Poll(code, mint); out != SlowDown {
		t.Fatalf("fast poll = %q", out)
	}
	// slow_down added 5s to the interval.
	c.add(DeviceInterval + time.Second)
	if out, _, _, _ := d.Poll(code, mint); out != SlowDown {
		t.Fatalf("poll inside the longer interval = %q", out)
	}
	// Each slow_down adds 5s: the interval is now 15s.
	c.add(3 * DeviceInterval)
	if out, _, _, _ := d.Poll(code, mint); out != Pending {
		t.Fatalf("poll after waiting = %q", out)
	}
	if out, _, _, _ := d.Poll("wrong", mint); out != Expired {
		t.Fatalf("unknown device code = %q", out)
	}

	if _, err := d.Approve(dev.UserCode); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Approve(dev.UserCode); !errors.Is(err, ErrUnknown) {
		t.Fatalf("second approve: %v", err)
	}
	if _, ok := d.Lookup(dev.UserCode); ok {
		t.Fatal("approved login still offered")
	}
	out, tok, _, err := d.Poll(code, mint)
	if err != nil || out != "" || tok != "alc_secret" || mints != 1 {
		t.Fatalf("approved poll: %q %q %v mints=%d", out, tok, err, mints)
	}
	// Handed out once.
	if out, _, _, _ := d.Poll(code, mint); out != Expired || mints != 1 {
		t.Fatalf("poll after hand-out = %q, mints=%d", out, mints)
	}
}

func TestDeviceDenyAndExpiry(t *testing.T) {
	d, c := newDevices()
	code, dev, _, _ := d.Start("cli", "192.0.2.1")
	if _, err := d.Deny(dev.UserCode); err != nil {
		t.Fatal(err)
	}
	var mints int
	if out, _, _, _ := d.Poll(code, mintOnce(t, &mints)); out != Denied {
		t.Fatalf("denied poll = %q", out)
	}
	if out, _, _, _ := d.Poll(code, mintOnce(t, &mints)); out != Expired || mints != 0 {
		t.Fatalf("poll after denial = %q", out)
	}

	code, dev, _, _ = d.Start("cli", "192.0.2.1")
	c.add(DeviceLifetime)
	if _, err := d.Approve(dev.UserCode); !errors.Is(err, ErrUnknown) {
		t.Fatalf("approve after expiry: %v", err)
	}
	if out, _, _, _ := d.Poll(code, mintOnce(t, &mints)); out != Expired || mints != 0 {
		t.Fatalf("expired poll = %q", out)
	}
}

func TestDevicesBounded(t *testing.T) {
	d, c := newDevices()
	for range maxDevices {
		if _, _, _, err := d.Start("cli", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := d.Start("cli", "192.0.2.1"); !errors.Is(err, ErrFull) {
		t.Fatalf("over the bound: %v", err)
	}
	c.add(DeviceLifetime)
	if _, _, _, err := d.Start("cli", "192.0.2.1"); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}
