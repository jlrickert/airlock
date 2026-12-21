package capbuf

import (
	"sync"
	"testing"
)

func TestBuffer(t *testing.T) {
	full := 0
	b := &Buffer{Max: 5, Full: func() { full++ }}
	if n, err := b.Write([]byte("abc")); n != 3 || err != nil || b.Truncated() || full != 0 {
		t.Fatalf("first write: %d %v %v %d", n, err, b.Truncated(), full)
	}
	kept := b.Bytes()
	// A write that only partly fits still reports all of it written.
	if n, _ := b.Write([]byte("defg")); n != 4 || !b.Truncated() || full != 1 {
		t.Fatalf("second write: %d %v %d", n, b.Truncated(), full)
	}
	if n, _ := b.Write([]byte("h")); n != 1 || full != 2 {
		t.Fatalf("third write: %d %d", n, full)
	}
	if got := string(b.Bytes()); got != "abcde" {
		t.Fatalf("kept %q", got)
	}
	if string(kept) != "abc" {
		t.Fatalf("an earlier result changed: %q", kept)
	}
	// A buffer that keeps nothing is not truncated by an empty write.
	z := &Buffer{}
	if _, _ = z.Write(nil); z.Truncated() {
		t.Fatal("empty write truncated")
	}
	if _, _ = z.Write([]byte("x")); !z.Truncated() || len(z.Bytes()) != 0 {
		t.Fatal("zero buffer kept bytes")
	}
}

func TestBufferConcurrent(t *testing.T) {
	b := &Buffer{Max: 1000}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				_, _ = b.Write([]byte("x"))
				_ = b.Bytes()
			}
		})
	}
	wg.Wait()
	if len(b.Bytes()) != 1000 || !b.Truncated() {
		t.Fatalf("kept %d, truncated %v", len(b.Bytes()), b.Truncated())
	}
}
