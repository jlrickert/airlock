package approval

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

// Change approval settings.
const (
	// ChangeLifetime is how long a change waits for the owner, and how long
	// a decided change waits for its CLI to collect the outcome.
	ChangeLifetime = 10 * time.Minute
	// ReplayTimeout bounds running an approved change.
	ReplayTimeout = 15 * time.Minute
	maxChanges    = 64
	// maxPerToken bounds one credential's waiting changes, so a stolen
	// one cannot fill the queue and lock out the others.
	maxPerToken = 8
)

// Change states.
const (
	StatePending = "pending"
	StateRunning = "running"
	StateDone    = "done"
	StateDenied  = "denied"
	StateExpired = "expired"
)

// Result is the answer an approved change got when it ran.
type Result struct {
	Status      int
	ContentType string
	Body        []byte
}

// Change is a CLI request held for the owner's approval.
type Change struct {
	ID string
	// Token is the name of the token that sent it; only that token may
	// collect the outcome.
	Token       string
	Method      string
	Path        string
	ContentType string
	Body        []byte
	Addr        string
	Created     time.Time
	Expires     time.Time
	State       string
	Decided     time.Time
}

type entry struct {
	Change
	replay func(context.Context) Result
	result *Result
	done   chan struct{} // closed when the change is denied or has run
}

// Queue holds changes waiting for approval.
type Queue struct {
	// Now defaults to time.Now.
	Now func() time.Time

	mu sync.Mutex
	m  map[string]*entry
	// stop ends approved changes still running when the queue closes;
	// running counts them.
	stop    context.Context
	cancel  context.CancelFunc
	closed  bool
	running sync.WaitGroup
}

// ErrClosed means the gateway is shutting down and runs nothing more.
var ErrClosed = errors.New("the gateway is shutting down")

// started returns the context approved changes run under; the caller
// holds mu.
func (q *Queue) started() context.Context {
	if q.stop == nil {
		q.stop, q.cancel = context.WithCancel(context.Background())
	}
	return q.stop
}

// Close ends the approved changes still running and waits for them, or
// for ctx. Nothing is approved after it.
func (q *Queue) Close(ctx context.Context) error {
	q.mu.Lock()
	q.closed = true
	q.started()
	q.cancel()
	q.mu.Unlock()
	done := make(chan struct{})
	go func() {
		q.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (q *Queue) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

// sweep drops what nobody can use any more; the caller holds mu.
func (q *Queue) sweep(now time.Time) {
	for id, e := range q.m {
		switch e.State {
		case StatePending:
			if !now.Before(e.Expires) {
				delete(q.m, id)
			}
		case StateDone, StateDenied:
			if now.Sub(e.Decided) >= ChangeLifetime {
				delete(q.m, id)
			}
		}
	}
}

// Add holds a change. replay runs it once it is approved.
func (q *Queue) Add(c Change, replay func(context.Context) Result) (Change, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	if q.m == nil {
		q.m = map[string]*entry{}
	}
	q.sweep(now)
	if len(q.m) >= maxChanges {
		return Change{}, ErrFull
	}
	waiting := 0
	for _, e := range q.m {
		if e.Token == c.Token && q.state(e, now).State == StatePending {
			waiting++
		}
	}
	if waiting >= maxPerToken {
		return Change{}, ErrFull
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return Change{}, err
	}
	c.ID, c.Created, c.Expires, c.State = hex.EncodeToString(b), now, now.Add(ChangeLifetime), StatePending
	q.m[c.ID] = &entry{Change: c, replay: replay, done: make(chan struct{})}
	return c, nil
}

// state is a change as it stands now; the caller holds mu.
func (q *Queue) state(e *entry, now time.Time) Change {
	c := e.Change
	if c.State == StatePending && !now.Before(c.Expires) {
		c.State = StateExpired
	}
	return c
}

// Pending lists changes waiting for the owner, oldest first.
func (q *Queue) Pending() []Change {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	q.sweep(now)
	var out []Change
	for _, e := range q.m {
		if e.State == StatePending {
			out = append(out, e.Change)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out
}

// Get returns a change in any state.
func (q *Queue) Get(id string) (Change, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	e, ok := q.m[id]
	if !ok {
		return Change{}, false
	}
	return q.state(e, q.now()), true
}

// Approve runs a pending change in the background.
func (q *Queue) Approve(id string) (Change, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	e, ok := q.m[id]
	if !ok || q.state(e, now).State != StatePending {
		return Change{}, ErrUnknown
	}
	if q.closed {
		return Change{}, ErrClosed
	}
	e.State, e.Decided = StateRunning, now
	ctx, cancel := context.WithTimeout(q.started(), ReplayTimeout)
	q.running.Add(1)
	go func() {
		defer q.running.Done()
		defer cancel()
		res := e.replay(ctx)
		q.mu.Lock()
		defer q.mu.Unlock()
		e.result, e.State, e.Decided = &res, StateDone, q.now()
		e.replay = nil
		close(e.done)
	}()
	return e.Change, nil
}

// Deny refuses a pending change.
func (q *Queue) Deny(id string) (Change, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := q.now()
	e, ok := q.m[id]
	if !ok || q.state(e, now).State != StatePending {
		return Change{}, ErrUnknown
	}
	e.State, e.Decided, e.replay = StateDenied, now, nil
	close(e.done)
	return e.Change, nil
}

// Wait waits until the change is decided, has expired, or ctx ends, for
// the token that sent it. A final outcome (done with its result, denied or
// expired) is handed out once; the change is then gone.
func (q *Queue) Wait(ctx context.Context, id, token string) (Change, *Result, error) {
	for {
		q.mu.Lock()
		e, ok := q.m[id]
		if !ok || e.Token != token {
			q.mu.Unlock()
			return Change{}, nil, ErrUnknown
		}
		now := q.now()
		c := q.state(e, now)
		switch c.State {
		case StateDone, StateDenied, StateExpired:
			delete(q.m, id)
			res := e.result
			q.mu.Unlock()
			return c, res, nil
		}
		done, left := e.done, e.Expires.Sub(now)
		q.mu.Unlock()
		if c.State == StateRunning {
			left = ReplayTimeout
		}
		t := time.NewTimer(left)
		select {
		case <-ctx.Done():
			t.Stop()
			return c, nil, nil
		case <-done:
		case <-t.C:
		}
		t.Stop()
	}
}
