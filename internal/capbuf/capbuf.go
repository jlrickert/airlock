// Package capbuf keeps the start of an output of unknown size.
package capbuf

import "sync"

// Buffer keeps the first Max bytes written to it, drops the rest and
// remembers that it did. Several goroutines may use it at once.
type Buffer struct {
	Max int
	// Full, if set, is called after each write that dropped bytes.
	Full func()

	mu        sync.Mutex
	buf       []byte
	truncated bool
}

// Write never fails: what does not fit is dropped.
func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	if room := b.Max - len(b.buf); room < len(p) {
		b.truncated = true
		b.buf = append(b.buf, p[:max(room, 0)]...)
	} else {
		b.buf = append(b.buf, p...)
	}
	dropped := b.truncated
	b.mu.Unlock()
	if dropped && b.Full != nil {
		b.Full()
	}
	return len(p), nil
}

// Bytes is what was kept so far. Later writes do not change it.
func (b *Buffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf[:len(b.buf):len(b.buf)]
}

// Truncated reports whether anything was dropped.
func (b *Buffer) Truncated() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.truncated
}
