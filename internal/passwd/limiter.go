package passwd

import (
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

// Limiter slows password and code guessing. It counts failures per key
// (e.g. a client address) in memory.
type Limiter struct {
	now  func() time.Time
	mu   sync.Mutex
	seen map[string]*failures
}

type failures struct {
	count int
	first time.Time
}

// NewLimiter returns a limiter; now defaults to time.Now.
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, seen: map[string]*failures{}}
}

// Allow reports whether another attempt may be made for key.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, ok := l.seen[key]
	if !ok {
		return true
	}
	if l.now().Sub(f.first) > FailureWindow {
		delete(l.seen, key)
		return true
	}
	return f.count < MaxFailures
}

// Fail records a failed attempt for key.
func (l *Limiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if f, ok := l.seen[key]; ok && now.Sub(f.first) <= FailureWindow {
		f.count++
		return
	}
	if len(l.seen) >= limiterCap {
		for k, f := range l.seen {
			if now.Sub(f.first) > FailureWindow {
				delete(l.seen, k)
			}
		}
		if len(l.seen) >= limiterCap {
			l.seen = map[string]*failures{}
		}
	}
	l.seen[key] = &failures{count: 1, first: now}
}

// Reset forgets key after a success.
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, key)
}
