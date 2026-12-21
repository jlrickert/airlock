// Package audit writes typed audit records and keeps the most recent ones
// in memory. The owner can read and follow them through the API (airlock
// audit tail). The audit log file or stream stays the durable record; the
// ring is a window on it.
package audit

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Record is one audit record as the ring keeps it.
type Record struct {
	Seq  uint64    `json:"seq"`
	Time time.Time `json:"time"`
	// Type is the event's type.
	Type  string         `json:"type"`
	Attrs map[string]any `json:"attrs"`
}

// Str returns a string attribute, or "".
func (r Record) Str(key string) string {
	s, _ := r.Attrs[key].(string)
	return s
}

// OK reports whether the record is of something that happened, not a
// refusal or a failure.
func (r Record) OK() bool {
	ok, _ := r.Attrs[KeyOK].(bool)
	return ok
}

// Filter selects records. Empty fields match everything.
type Filter struct {
	Connection string // the record's target
	Actor      string
	Tool       string
	// Type is an event type, or the word its types start with: "tunnel"
	// selects tunnel_open and tunnel_close.
	Type string
}

func (f Filter) match(r Record) bool {
	return (f.Connection == "" || r.Str(KeyTarget) == f.Connection) &&
		(f.Actor == "" || r.Str(KeyActor) == f.Actor) &&
		(f.Tool == "" || r.Str(KeyTool) == f.Tool) &&
		(f.Type == "" || r.Type == f.Type || strings.HasPrefix(r.Type, f.Type+"_"))
}

// Ring holds the last records written through its handler.
type Ring struct {
	mu      sync.Mutex
	buf     []Record
	start   int    // index of the oldest record in buf
	last    uint64 // sequence number of the newest record; 0 when empty
	changed chan struct{}
}

// NewRing returns a ring that keeps the last n records.
func NewRing(n int) *Ring {
	if n < 1 {
		n = 1
	}
	return &Ring{buf: make([]Record, 0, n), changed: make(chan struct{})}
}

func (r *Ring) add(rec Record) {
	r.mu.Lock()
	r.last++
	rec.Seq = r.last
	if len(r.buf) < cap(r.buf) {
		r.buf = append(r.buf, rec)
	} else {
		r.buf[r.start] = rec
		r.start = (r.start + 1) % len(r.buf)
	}
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
}

// Read returns matching records, oldest first, and the sequence number to
// pass as after next time. With after 0 it returns the newest limit
// matches; otherwise the first limit matches newer than after.
func (r *Ring) Read(after uint64, f Filter, limit int) (recs []Record, next uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.read(after, f, limit)
}

func (r *Ring) read(after uint64, f Filter, limit int) ([]Record, uint64) {
	if limit <= 0 {
		limit = cap(r.buf)
	}
	if after > r.last {
		after = 0 // a cursor from before a restart: numbering began again
	}
	var out []Record
	n := len(r.buf)
	if after == 0 {
		for i := n - 1; i >= 0 && len(out) < limit; i-- {
			if rec := r.buf[(r.start+i)%n]; f.match(rec) {
				out = append(out, rec)
			}
		}
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return out, r.last
	}
	next := after
	for i := range n {
		rec := r.buf[(r.start+i)%n]
		if rec.Seq <= after {
			continue
		}
		if len(out) == limit {
			break
		}
		next = rec.Seq
		if f.match(rec) {
			out = append(out, rec)
		}
	}
	if len(out) < limit {
		next = max(next, r.last)
	}
	return out, next
}

// Wait is Read that, when nothing matches, waits for new records until ctx
// ends. It returns what it has when ctx ends, without an error.
func (r *Ring) Wait(ctx context.Context, after uint64, f Filter, limit int) ([]Record, uint64) {
	return r.wait(ctx, after, f, limit, true)
}

// WaitNewer is Wait for a reader that has seen everything up to after,
// after 0 included: it never answers at once with the records already
// there, so an empty ring is waited on like any other.
func (r *Ring) WaitNewer(ctx context.Context, after uint64, f Filter, limit int) ([]Record, uint64) {
	return r.wait(ctx, after, f, limit, false)
}

func (r *Ring) wait(ctx context.Context, after uint64, f Filter, limit int, newestAtZero bool) ([]Record, uint64) {
	for {
		r.mu.Lock()
		recs, next := r.read(after, f, limit)
		changed := r.changed
		r.mu.Unlock()
		if len(recs) > 0 || (after == 0 && newestAtZero) {
			return recs, next
		}
		after = next
		select {
		case <-ctx.Done():
			return nil, next
		case <-changed:
		}
	}
}

// Handler returns a slog handler that records into the ring and passes
// every record on to next.
func (r *Ring) Handler(next slog.Handler) slog.Handler {
	return &handler{ring: r, next: next}
}

type handler struct {
	ring   *Ring
	next   slog.Handler
	attrs  []slog.Attr
	prefix string // group prefix for attributes added later
}

// Enabled is always true: the ring keeps every record, whatever next takes.
func (h *handler) Enabled(context.Context, slog.Level) bool { return true }

func (h *handler) Handle(ctx context.Context, rec slog.Record) error {
	attrs := map[string]any{}
	for _, a := range h.attrs {
		put(attrs, "", a)
	}
	rec.Attrs(func(a slog.Attr) bool {
		put(attrs, h.prefix, a)
		return true
	})
	t := rec.Time
	if t.IsZero() {
		t = time.Now()
	}
	h.ring.add(Record{Time: t, Type: rec.Message, Attrs: attrs})
	if !h.next.Enabled(ctx, rec.Level) {
		return nil
	}
	return h.next.Handle(ctx, rec)
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	c := *h
	c.attrs = append([]slog.Attr(nil), h.attrs...)
	for _, a := range as {
		a.Key = h.prefix + a.Key
		c.attrs = append(c.attrs, a)
	}
	c.next = h.next.WithAttrs(as)
	return &c
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	c := *h
	c.prefix = h.prefix + name + "."
	c.next = h.next.WithGroup(name)
	return &c
}

// put flattens an attribute into m with dotted keys for groups.
func put(m map[string]any, prefix string, a slog.Attr) {
	v := a.Value.Resolve()
	if v.Kind() == slog.KindGroup {
		p := prefix
		if a.Key != "" {
			p += a.Key + "."
		}
		for _, g := range v.Group() {
			put(m, p, g)
		}
		return
	}
	if a.Key == "" {
		return
	}
	switch v.Kind() {
	case slog.KindDuration:
		m[prefix+a.Key] = v.Duration().String()
	case slog.KindTime:
		m[prefix+a.Key] = v.Time()
	case slog.KindAny:
		if err, ok := v.Any().(error); ok {
			m[prefix+a.Key] = err.Error()
			return
		}
		m[prefix+a.Key] = v.Any()
	default:
		m[prefix+a.Key] = v.Any()
	}
}
