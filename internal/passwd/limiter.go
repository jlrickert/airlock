// Package passwd hashes and checks the owner's password (argon2id in PHC
// format), seals small secrets under a password-derived key, and limits
// guessing. The hashing follows toolrack's internal/auth.
package passwd

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	// MaxFailures failed attempts within FailureWindow lock a key out until
	// the window has passed.
	MaxFailures   = 5
	FailureWindow = 10 * time.Minute
	// limiterCap bounds the table, so a flood of addresses cannot grow it
	// without limit.
	limiterCap = 10000
)

// overflow is the bucket every new key shares while the table is full. A
// flood therefore locks out only newcomers, never resets anyone's count.
const overflow = "\x00overflow"

// Limiter slows password and code guessing. It counts failures per key
// (e.g. a client address) in memory. A key that is an IP address, alone
// or after a "name:" prefix, counts per address for IPv4 and per /64 for
// IPv6, since one host usually holds a whole /64.
type Limiter struct {
	now  func() time.Time
	max  int
	mu   sync.Mutex
	seen map[string]*failures
}

type failures struct {
	count int
	first time.Time
}

// NewLimiter returns a limiter allowing MaxFailures per FailureWindow; now
// defaults to time.Now.
func NewLimiter(now func() time.Time) *Limiter {
	return NewLimiterMax(now, MaxFailures)
}

// NewLimiterMax returns a limiter allowing max failures per FailureWindow.
func NewLimiterMax(now func() time.Time, max int) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, max: max, seen: map[string]*failures{}}
}

// Key returns the key a limiter counts key under.
func Key(key string) string {
	if a, err := netip.ParseAddr(key); err == nil {
		return addrKey(a)
	}
	if i := strings.IndexByte(key, ':'); i > 0 {
		if a, err := netip.ParseAddr(key[i+1:]); err == nil {
			return key[:i+1] + addrKey(a)
		}
	}
	return key
}

func addrKey(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// live returns key's record, dropping it once its window has passed.
func (l *Limiter) live(key string, now time.Time) (*failures, bool) {
	f, ok := l.seen[key]
	if ok && now.Sub(f.first) > FailureWindow {
		delete(l.seen, key)
		return nil, false
	}
	return f, ok
}

// Allow reports whether another attempt may be made for key.
func (l *Limiter) Allow(key string) bool {
	key = Key(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if f, ok := l.live(key, now); ok {
		return f.count < l.max
	}
	if len(l.seen) >= limiterCap {
		if f, ok := l.live(overflow, now); ok {
			return f.count < l.max
		}
	}
	return true
}

// Fail records a failed attempt for key.
func (l *Limiter) Fail(key string) {
	key = Key(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if f, ok := l.live(key, now); ok {
		f.count++
		return
	}
	if len(l.seen) >= limiterCap {
		for k, f := range l.seen {
			if now.Sub(f.first) > FailureWindow {
				delete(l.seen, k)
			}
		}
	}
	if len(l.seen) >= limiterCap {
		key = overflow
		if f, ok := l.live(key, now); ok {
			f.count++
			return
		}
		// The table is full of live entries: make room for the shared
		// bucket by dropping one at random rather than all of them.
		for k := range l.seen {
			delete(l.seen, k)
			break
		}
	}
	l.seen[key] = &failures{count: 1, first: now}
}

// Reset forgets key after a success.
func (l *Limiter) Reset(key string) {
	key = Key(key)
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, key)
}
