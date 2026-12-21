package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

func seqs(recs []Record) []uint64 {
	var out []uint64
	for _, r := range recs {
		out = append(out, r.Seq)
	}
	return out
}

func equal(a, b []uint64) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestRingTeeAndWrap(t *testing.T) {
	r := NewRing(3)
	var out bytes.Buffer
	log := slog.New(r.Handler(slog.NewJSONHandler(&out, nil))).With("log", "audit")
	for i, target := range []string{"web-1", "web-2", "web-1", "db-1", "web-1"} {
		log.Info("tool_call", "tool", "tail_log", "target", target, "n", i, "error", errors.New("boom"),
			slog.Group("g", "d", time.Second))
	}
	// The next handler sees every record.
	if n := bytes.Count(out.Bytes(), []byte("\n")); n != 5 {
		t.Fatalf("tee wrote %d records", n)
	}
	recs, next := r.Read(0, Filter{}, 0)
	if !equal(seqs(recs), []uint64{3, 4, 5}) || next != 5 {
		t.Fatalf("wrapped ring %v next %d", seqs(recs), next)
	}
	rec := recs[2]
	if rec.Type != "tool_call" || rec.Str("log") != "audit" || rec.Str("target") != "web-1" ||
		rec.Str("error") != "boom" || rec.Attrs["g.d"] != "1s" {
		t.Fatalf("record %+v", rec)
	}
	if _, err := json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
}

func TestRingReadFilters(t *testing.T) {
	r := NewRing(10)
	log := slog.New(r.Handler(slog.NewJSONHandler(io.Discard, nil)))
	for _, c := range []struct{ tool, target string }{
		{"a", "web-1"}, {"b", "web-1"}, {"a", "web-2"}, {"a", "web-1"}, {"b", "web-2"},
	} {
		log.Info("tool_call", "tool", c.tool, "target", c.target)
	}
	log.Info("tool_call", "tool", "a", "target", "web-9", "actor", "ci")
	log.Info("tunnel_open", "target", "web-9", "actor", "ci")
	log.Info("tunnel_close", "target", "web-9", "actor", "ci")
	log.Info("tunneling", "target", "web-9")
	if recs, _ := r.Read(0, Filter{Actor: "ci", Tool: "a"}, 0); !equal(seqs(recs), []uint64{6}) {
		t.Fatalf("actor filter %v", seqs(recs))
	}
	// A type selects itself, and a word the types that start with it.
	if recs, _ := r.Read(0, Filter{Type: "tunnel"}, 0); !equal(seqs(recs), []uint64{7, 8}) {
		t.Fatalf("type word filter %v", seqs(recs))
	}
	if recs, _ := r.Read(0, Filter{Type: "tunnel_close"}, 0); !equal(seqs(recs), []uint64{8}) {
		t.Fatalf("type filter %v", seqs(recs))
	}
	r = NewRing(10)
	log = slog.New(r.Handler(slog.NewJSONHandler(io.Discard, nil)))
	for _, c := range []struct{ tool, target string }{
		{"a", "web-1"}, {"b", "web-1"}, {"a", "web-2"}, {"a", "web-1"}, {"b", "web-2"},
	} {
		log.Info("tool_call", "tool", c.tool, "target", c.target)
	}
	recs, _ := r.Read(0, Filter{Connection: "web-1", Tool: "a"}, 0)
	if !equal(seqs(recs), []uint64{1, 4}) {
		t.Fatalf("filter %v", seqs(recs))
	}
	recs, next := r.Read(0, Filter{}, 2)
	if !equal(seqs(recs), []uint64{4, 5}) || next != 5 {
		t.Fatalf("newest two %v next %d", seqs(recs), next)
	}
	// Paging forward.
	recs, next = r.Read(1, Filter{}, 2)
	if !equal(seqs(recs), []uint64{2, 3}) || next != 3 {
		t.Fatalf("page %v next %d", seqs(recs), next)
	}
	// Filtered-out records still advance next.
	recs, next = r.Read(3, Filter{Tool: "b"}, 0)
	if !equal(seqs(recs), []uint64{5}) || next != 5 {
		t.Fatalf("after 3 %v next %d", seqs(recs), next)
	}
	recs, next = r.Read(5, Filter{}, 0)
	if len(recs) != 0 || next != 5 {
		t.Fatalf("nothing new %v next %d", seqs(recs), next)
	}
	// A cursor from before a restart starts over.
	if recs, _ := r.Read(99, Filter{}, 1); !equal(seqs(recs), []uint64{5}) {
		t.Fatalf("stale cursor %v", seqs(recs))
	}
}

func TestRingWait(t *testing.T) {
	r := NewRing(10)
	log := slog.New(r.Handler(slog.NewJSONHandler(io.Discard, nil)))
	log.Info("tool_call", "tool", "a")
	got := make(chan []Record, 1)
	go func() {
		recs, _ := r.Wait(context.Background(), 1, Filter{Tool: "b"}, 0)
		got <- recs
	}()
	time.Sleep(20 * time.Millisecond)
	log.Info("tool_call", "tool", "a") // filtered out; keeps waiting
	select {
	case recs := <-got:
		t.Fatalf("returned early with %v", seqs(recs))
	case <-time.After(50 * time.Millisecond):
	}
	log.Info("tool_call", "tool", "b")
	select {
	case recs := <-got:
		if !equal(seqs(recs), []uint64{3}) {
			t.Fatalf("waited for %v", seqs(recs))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Wait did not return")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	recs, next := r.Wait(ctx, 3, Filter{}, 0)
	if len(recs) != 0 || next != 3 {
		t.Fatalf("timeout %v next %d", seqs(recs), next)
	}
}

func TestRingWaitNewerFromEmpty(t *testing.T) {
	r := NewRing(10)
	log := slog.New(r.Handler(slog.NewJSONHandler(io.Discard, nil)))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if recs, next := r.WaitNewer(ctx, 0, Filter{}, 0); len(recs) != 0 || next != 0 {
		t.Fatalf("empty ring answered %v next %d", seqs(recs), next)
	}
	if recs, _ := r.Wait(context.Background(), 0, Filter{}, 0); len(recs) != 0 {
		t.Fatalf("Wait from 0 should answer at once, got %v", seqs(recs))
	}
	got := make(chan []Record, 1)
	go func() {
		recs, _ := r.WaitNewer(context.Background(), 0, Filter{}, 0)
		got <- recs
	}()
	time.Sleep(20 * time.Millisecond)
	log.Info("tool_call", "tool", "a")
	select {
	case recs := <-got:
		if !equal(seqs(recs), []uint64{1}) {
			t.Fatalf("waited for %v", seqs(recs))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitNewer did not return")
	}
}
