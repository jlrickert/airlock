// Package approval holds what waits for the owner in the browser: CLI
// logins by device code (Devices) and, later, CLI changes waiting for a
// passkey. Everything is in memory; a restart drops it.
package approval

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"time"
)

// Device login defaults (RFC 8628).
const (
	DeviceLifetime = 10 * time.Minute
	DeviceInterval = 5 * time.Second
	// maxDevices bounds pending logins, so a flood cannot grow the table.
	maxDevices = 64
	// userAlphabet has no vowels (no words) and no look-alikes.
	userAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
	userLen      = 8
)

// Poll outcomes, as RFC 8628 names them.
const (
	Pending  = "authorization_pending"
	SlowDown = "slow_down"
	Denied   = "access_denied"
	Expired  = "expired_token"
)

// ErrFull means too many logins are pending; try again later.
var ErrFull = errors.New("too many pending logins")

// ErrUnknown means the code is not (or no longer) pending.
var ErrUnknown = errors.New("unknown or expired code")

// Device is a pending login as the GUI shows it.
type Device struct {
	UserCode string
	Client   string
	Addr     string
	Created  time.Time
	Expires  time.Time
}

type device struct {
	Device
	deviceCode string
	interval   time.Duration
	lastPoll   time.Time
	approved   bool
	denied     bool
}

// Devices holds pending device logins.
type Devices struct {
	// Now defaults to time.Now; Interval to DeviceInterval.
	Now      func() time.Time
	Interval time.Duration

	mu     sync.Mutex
	byUser map[string]*device
}

func (d *Devices) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Devices) interval() time.Duration {
	if d.Interval > 0 {
		return d.Interval
	}
	return DeviceInterval
}

// sweep drops expired entries; the caller holds mu.
func (d *Devices) sweep(now time.Time) {
	for k, v := range d.byUser {
		if !now.Before(v.Expires) {
			delete(d.byUser, k)
		}
	}
}

// Start registers a login for client (a name the CLI gives) from addr. It
// returns the secret device code the CLI polls with, the user code the
// owner confirms, and the poll interval.
func (d *Devices) Start(client, addr string) (deviceCode string, dev Device, interval time.Duration, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	if d.byUser == nil {
		d.byUser = map[string]*device{}
	}
	d.sweep(now)
	if len(d.byUser) >= maxDevices {
		return "", Device{}, 0, ErrFull
	}
	user := newUserCode()
	for d.byUser[user] != nil {
		user = newUserCode()
	}
	v := &device{
		Device: Device{UserCode: user, Client: cleanClient(client), Addr: addr, Created: now,
			Expires: now.Add(DeviceLifetime)},
		deviceCode: newDeviceCode(),
		interval:   d.interval(),
	}
	d.byUser[user] = v
	return v.deviceCode, v.Device, v.interval, nil
}

// Lookup returns the pending login for a user code the owner typed.
func (d *Devices) Lookup(userCode string) (Device, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(NormalizeUserCode(userCode))
	if v == nil || v.approved || v.denied {
		return Device{}, false
	}
	return v.Device, true
}

func (d *Devices) get(user string) *device {
	v := d.byUser[user]
	if v == nil || !d.now().Before(v.Expires) {
		delete(d.byUser, user)
		return nil
	}
	return v
}

// Approve lets the login's next poll collect a token.
func (d *Devices) Approve(userCode string) (Device, error) {
	return d.decide(userCode, true)
}

// Deny makes the login's next poll fail with access_denied.
func (d *Devices) Deny(userCode string) (Device, error) {
	return d.decide(userCode, false)
}

func (d *Devices) decide(userCode string, approve bool) (Device, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	v := d.get(NormalizeUserCode(userCode))
	if v == nil || v.approved || v.denied {
		return Device{}, ErrUnknown
	}
	v.approved, v.denied = approve, !approve
	return v.Device, nil
}

// Poll answers the CLI's poll for deviceCode. Once approved, mint is called
// (under the lock, so only once) to create the session token; the login is
// then gone and later polls get expired_token. A denial is reported once.
func (d *Devices) Poll(deviceCode string, mint func(Device) (token string, expires time.Time, err error)) (outcome, token string, expires time.Time, err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	var v *device
	for _, c := range d.byUser {
		if subtle.ConstantTimeCompare([]byte(c.deviceCode), []byte(deviceCode)) == 1 {
			v = c
			break
		}
	}
	if v == nil || !now.Before(v.Expires) {
		if v != nil {
			delete(d.byUser, v.UserCode)
		}
		return Expired, "", time.Time{}, nil
	}
	switch {
	case v.denied:
		delete(d.byUser, v.UserCode)
		return Denied, "", time.Time{}, nil
	case v.approved:
		token, expires, err = mint(v.Device)
		if err != nil {
			return "", "", time.Time{}, err
		}
		delete(d.byUser, v.UserCode)
		return "", token, expires, nil
	}
	if !v.lastPoll.IsZero() && now.Sub(v.lastPoll) < v.interval {
		v.interval += DeviceInterval
		v.lastPoll = now
		return SlowDown, "", time.Time{}, nil
	}
	v.lastPoll = now
	return Pending, "", time.Time{}, nil
}

// NormalizeUserCode upper-cases a typed code and drops separators, then
// formats it as XXXX-XXXX.
func NormalizeUserCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if strings.ContainsRune(userAlphabet, r) {
			b.WriteRune(r)
		}
	}
	c := b.String()
	if len(c) != userLen {
		return ""
	}
	return c[:4] + "-" + c[4:]
}

func newUserCode() string {
	b := make([]byte, userLen)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	out := make([]byte, userLen)
	for i, x := range b {
		// 256 is not a multiple of 20; reject the biased top values.
		for int(x) >= 240 {
			var one [1]byte
			if _, err := rand.Read(one[:]); err != nil {
				panic(err)
			}
			x = one[0]
		}
		out[i] = userAlphabet[int(x)%len(userAlphabet)]
	}
	return string(out[:4]) + "-" + string(out[4:])
}

func newDeviceCode() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// cleanClient keeps a client name short and printable.
func cleanClient(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	if s == "" {
		s = "airlock CLI"
	}
	return s
}

// Pending counts logins waiting for the owner.
func (d *Devices) Pending() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.sweep(d.now())
	n := 0
	for _, v := range d.byUser {
		if !v.approved && !v.denied {
			n++
		}
	}
	return n
}
