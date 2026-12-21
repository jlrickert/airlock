package approval

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func newQueue() (*Queue, *clock) {
	c := &clock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	return &Queue{Now: c.now}, c
}

func quick() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 50*time.Millisecond)
}

func TestQueueApprove(t *testing.T) {
	q, _ := newQueue()
	ran := 0
	c, err := q.Add(Change{Token: "cli-1", Method: "PUT", Path: "/api/v1/scripts/x", Body: []byte(`{}`)},
		func(context.Context) Result {
			ran++
			return Result{Status: http.StatusOK, ContentType: "application/json", Body: []byte(`{"ok":true}`)}
		})
	if err != nil || c.ID == "" || c.State != StatePending {
		t.Fatalf("add: %+v %v", c, err)
	}
	if p := q.Pending(); len(p) != 1 || p[0].ID != c.ID {
		t.Fatalf("pending: %+v", p)
	}
	// Still pending when the wait ends.
	ctx, cancel := quick()
	got, res, err := q.Wait(ctx, c.ID, "cli-1")
	cancel()
	if err != nil || got.State != StatePending || res != nil {
		t.Fatalf("wait while pending: %+v %v %v", got, res, err)
	}
	// Only the token that sent it may wait for it.
	if _, _, err := q.Wait(context.Background(), c.ID, "cli-2"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("other token: %v", err)
	}

	if _, err := q.Approve(c.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := q.Approve(c.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("second approve: %v", err)
	}
	if _, err := q.Deny(c.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("deny after approve: %v", err)
	}
	if len(q.Pending()) != 0 {
		t.Fatal("approved change still pending")
	}
	got, res, err = q.Wait(context.Background(), c.ID, "cli-1")
	if err != nil || got.State != StateDone || res == nil || res.Status != http.StatusOK || string(res.Body) != `{"ok":true}` || ran != 1 {
		t.Fatalf("wait after approve: %+v %+v %v ran=%d", got, res, err, ran)
	}
	// The outcome is handed out once.
	if _, _, err := q.Wait(context.Background(), c.ID, "cli-1"); !errors.Is(err, ErrUnknown) {
		t.Fatalf("second collection: %v", err)
	}
}

func TestQueueDenyAndExpiry(t *testing.T) {
	q, clk := newQueue()
	never := func(context.Context) Result { t.Error("denied change ran"); return Result{} }
	c, _ := q.Add(Change{Token: "t"}, never)
	if _, err := q.Deny(c.ID); err != nil {
		t.Fatal(err)
	}
	if got, res, err := q.Wait(context.Background(), c.ID, "t"); err != nil || got.State != StateDenied || res != nil {
		t.Fatalf("denied: %+v %v %v", got, res, err)
	}

	c, _ = q.Add(Change{Token: "t"}, never)
	clk.add(ChangeLifetime)
	if got, ok := q.Get(c.ID); !ok || got.State != StateExpired {
		t.Fatalf("get after expiry: %+v %v", got, ok)
	}
	if _, err := q.Approve(c.ID); !errors.Is(err, ErrUnknown) {
		t.Fatalf("approve after expiry: %v", err)
	}
	if got, _, err := q.Wait(context.Background(), c.ID, "t"); err != nil || got.State != StateExpired {
		t.Fatalf("wait after expiry: %+v %v", got, err)
	}
	if len(q.Pending()) != 0 {
		t.Fatal("expired change listed")
	}
}

func TestQueueBounded(t *testing.T) {
	q, clk := newQueue()
	for i := range maxChanges {
		if _, err := q.Add(Change{Token: fmt.Sprintf("t%d", i)}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.Add(Change{Token: "t"}, nil); !errors.Is(err, ErrFull) {
		t.Fatalf("over the bound: %v", err)
	}
	clk.add(ChangeLifetime)
	if _, err := q.Add(Change{Token: "t"}, nil); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
}

// One credential cannot fill the queue for the others.
func TestQueuePerToken(t *testing.T) {
	q, _ := newQueue()
	for range maxPerToken {
		if _, err := q.Add(Change{Token: "stolen"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := q.Add(Change{Token: "stolen"}, nil); !errors.Is(err, ErrFull) {
		t.Fatalf("past the per-token bound: %v", err)
	}
	c, err := q.Add(Change{Token: "owner"}, nil)
	if err != nil {
		t.Fatalf("another token: %v", err)
	}
	if _, err := q.Deny(c.ID); err != nil {
		t.Fatal(err)
	}
}

// Closing the queue ends a change still running, waits for it, and runs
// nothing after.
func TestQueueClose(t *testing.T) {
	q, _ := newQueue()
	started := make(chan struct{})
	c, _ := q.Add(Change{Token: "cli-1", Method: "POST", Path: "/api/v1/x"}, func(ctx context.Context) Result {
		close(started)
		<-ctx.Done()
		return Result{Status: http.StatusServiceUnavailable}
	})
	later, _ := q.Add(Change{Token: "cli-1", Method: "POST", Path: "/api/v1/y"}, func(context.Context) Result {
		t.Error("ran after close")
		return Result{}
	})
	if _, err := q.Approve(c.ID); err != nil {
		t.Fatal(err)
	}
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := q.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	if got, res, err := q.Wait(context.Background(), c.ID, "cli-1"); err != nil || got.State != StateDone || res.Status != http.StatusServiceUnavailable {
		t.Fatalf("after close: %+v %+v %v", got, res, err)
	}
	if _, err := q.Approve(later.ID); !errors.Is(err, ErrClosed) {
		t.Fatalf("approve after close: %v", err)
	}
}
