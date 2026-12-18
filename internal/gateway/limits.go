package gateway

import (
	"context"
	"sync"
	"time"
)

// slots limits concurrent calls in total and per connection.
type slots struct {
	total   chan struct{}
	perConn int
	mu      sync.Mutex
	conns   map[string]chan struct{}
}

func newSlots(total, perConn int) *slots {
	return &slots{total: make(chan struct{}, total), perConn: perConn, conns: map[string]chan struct{}{}}
}

// acquire waits for a slot on conn and in total; release frees both.
func (s *slots) acquire(ctx context.Context, conn string) (release func(), err error) {
	s.mu.Lock()
	c := s.conns[conn]
	if c == nil {
		c = make(chan struct{}, s.perConn)
		s.conns[conn] = c
	}
	s.mu.Unlock()
	select {
	case c <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case s.total <- struct{}{}:
	case <-ctx.Done():
		<-c
		return nil, ctx.Err()
	}
	return func() { <-s.total; <-c }, nil
}

// limiter is a token bucket per agent token: RatePerMinute calls per
// minute with bursts up to the same number.
type limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	now     func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter() *limiter {
	return &limiter{buckets: map[string]*bucket{}, now: time.Now}
}

// allow reports whether one more call fits under perMinute (0: no limit).
func (l *limiter) allow(key string, perMinute int) bool {
	if perMinute <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.buckets[key]
	if b == nil {
		b = &bucket{tokens: float64(perMinute), last: now}
		l.buckets[key] = b
	}
	b.tokens = min(float64(perMinute), b.tokens+now.Sub(b.last).Minutes()*float64(perMinute))
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
