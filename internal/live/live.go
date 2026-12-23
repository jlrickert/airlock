// Package live is the registry of what is open through airlockd right
// now: tunnels, shells, logins to the SSH endpoint and jobs on databases.
// It holds the
// per-connection limits, knows which tunnels and shells belong to which
// login, and ends whatever stops being allowed: one watcher checks every
// open session's principal when the store changes.
package live

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
)

// Class is a kind of live session.
type Class string

// Classes.
const (
	Tunnel Class = "tunnel"
	Shell  Class = "shell"
	Login  Class = "login"
	// Job is a transfer, backup or restore of a database.
	Job Class = "job"
)

// Why a session ended, in its close record. Shells add their own.
const (
	ReasonClosed   = "closed"         // both sides finished
	ReasonError    = "error"          // a read or write failed
	ReasonIdle     = "idle"           // no traffic for the idle timeout
	ReasonMax      = "max_duration"   // reached its deadline
	ReasonShutdown = "shutdown"       // airlockd stopped
	ReasonRevoked  = "revoked"        // its credential stopped allowing it
	ReasonEnded    = "ended_by_owner" // the owner ended it (GUI, API or CLI)
)

// Limits bound one class of session.
type Limits struct {
	// PerConnection caps how many are open on one connection at a time,
	// however they were opened.
	PerConnection int
	// IdleTimeout ends one with no traffic either way for this long.
	IdleTimeout time.Duration
	// MaxDuration ends any this long after it opened.
	MaxDuration time.Duration
}

// Or returns l with its zero fields taken from d.
func (l Limits) Or(d Limits) Limits {
	if l.PerConnection <= 0 {
		l.PerConnection = d.PerConnection
	}
	if l.IdleTimeout <= 0 {
		l.IdleTimeout = d.IdleTimeout
	}
	if l.MaxDuration <= 0 {
		l.MaxDuration = d.MaxDuration
	}
	return l
}

// DefaultEvery is how often open sessions are checked when nothing in the
// store changed: it catches what only time ends, a certificate or grant
// running out.
const DefaultEvery = 15 * time.Second

// Config configures a Registry.
type Config struct {
	// Store, when set, is watched: any change checks every open session.
	Store *store.Store
	// Every is how often sessions are checked besides (DefaultEvery).
	Every time.Duration
	// Grants, when set, has sessions checked as soon as one is revoked.
	Grants *access.Grants
}

// Registry holds the open sessions.
type Registry struct {
	poke chan struct{}
	stop chan struct{}

	mu       sync.Mutex
	closed   bool
	limit    map[Class]int
	active   map[Class]map[string]int
	sessions map[*Session]struct{}
	wg       sync.WaitGroup
}

// New returns a Registry and starts its watcher. Close it.
func New(cfg Config) *Registry {
	if cfg.Every <= 0 {
		cfg.Every = DefaultEvery
	}
	r := &Registry{poke: make(chan struct{}, 1), stop: make(chan struct{}), limit: map[Class]int{},
		active: map[Class]map[string]int{}, sessions: map[*Session]struct{}{}}
	if cfg.Grants != nil {
		cfg.Grants.Changed = r.Check
	}
	var changed <-chan struct{}
	unwatch := func() {}
	if cfg.Store != nil {
		changed, unwatch = cfg.Store.Watch()
	}
	go func() {
		defer unwatch()
		tick := time.NewTicker(cfg.Every)
		defer tick.Stop()
		for {
			select {
			case <-r.stop:
				return
			case <-changed:
			case <-r.poke:
			case <-tick.C:
			}
			r.check()
		}
	}()
	return r
}

// Limit caps how many sessions of class c one connection may have. Zero
// is no cap.
func (r *Registry) Limit(c Class, perConnection int) {
	r.mu.Lock()
	r.limit[c] = perConnection
	r.mu.Unlock()
}

// Check has every open session's principal checked now. Call it after a
// change the store does not see.
func (r *Registry) Check() {
	select {
	case r.poke <- struct{}{}:
	default:
	}
}

// check ends the sessions whose principal no longer passes. Logins come
// last, and take what is open on them along, so that a tunnel or shell
// records that it was revoked and not that its client went away.
func (r *Registry) check() {
	r.mu.Lock()
	var open, logins []*Session
	for s := range r.sessions {
		if s.class == Login {
			logins = append(logins, s)
		} else {
			open = append(open, s)
		}
	}
	r.mu.Unlock()
	for _, s := range open {
		if s.ctx.Err() == nil && !s.who.Valid() {
			s.End(ReasonRevoked)
		}
	}
	for _, l := range logins {
		if l.ctx.Err() != nil || l.who.Valid() {
			continue
		}
		for _, s := range open {
			if s.who.Login == l.who.Login {
				s.End(ReasonRevoked)
			}
		}
		l.End(ReasonRevoked)
	}
}

// Start takes a slot of class c on the connection for who. It reports
// false when the connection has its limit, or the registry is closed.
// The session is checked from now on, and listed once it is Opened.
// Close it when it is over.
func (r *Registry) Start(c Class, who access.Principal, connection string) (*Session, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || (r.limit[c] > 0 && r.active[c][connection] >= r.limit[c]) {
		return nil, false
	}
	if r.active[c] == nil {
		r.active[c] = map[string]int{}
	}
	r.active[c][connection]++
	ctx, cancel := context.WithCancelCause(context.Background())
	s := &Session{r: r, class: c, who: who, conn: connection, ctx: ctx, cancel: cancel}
	r.sessions[s] = struct{}{}
	r.wg.Add(1)
	return s, true
}

// Active returns how many sessions of class c each connection has.
func (r *Registry) Active(c Class) map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]int, len(r.active[c]))
	for k, v := range r.active[c] {
		out[k] = v
	}
	return out
}

// End ends the listed session of class c with this ID, and with it what
// belongs to it: a login's tunnels and shells. It returns the session's
// connection, and false if there is no such session.
func (r *Registry) End(c Class, id, reason string) (connection string, ok bool) {
	if id == "" {
		return "", false
	}
	var self *Session
	var theirs []*Session
	r.mu.Lock()
	for s := range r.sessions {
		switch {
		case s.id == id && s.class == c:
			self = s
		case s.who.Parent() == id:
			theirs = append(theirs, s)
		}
	}
	r.mu.Unlock()
	if self == nil {
		return "", false
	}
	// What belongs to it first, so each records why it ended.
	for _, s := range theirs {
		s.End(reason)
	}
	self.End(reason)
	return self.conn, true
}

// Close ends every session as shut down, refuses new ones, and waits for
// them to finish, or for ctx.
func (r *Registry) Close(ctx context.Context) error {
	r.mu.Lock()
	first := !r.closed
	r.closed = true
	all := make([]*Session, 0, len(r.sessions))
	for s := range r.sessions {
		all = append(all, s)
	}
	r.mu.Unlock()
	if first {
		close(r.stop)
	}
	for _, s := range all {
		s.End(ReasonShutdown)
	}
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Session is one live tunnel, shell, login or job.
type Session struct {
	r      *Registry
	class  Class
	who    access.Principal
	conn   string
	ctx    context.Context
	cancel context.CancelCauseFunc

	// Guarded by the registry's mu.
	id     string
	opened time.Time
	info   func() any
	over   bool
}

// ended is the cancel cause of a session that was ended.
type ended string

func (e ended) Error() string { return string(e) }

// Open lists the session under id from now on. info returns its entry in
// the owner's lists: a TunnelInfo, a ShellInfo or a LoginInfo.
func (s *Session) Open(id string, info func() any) {
	s.r.mu.Lock()
	s.id, s.opened, s.info = id, time.Now(), info
	s.r.mu.Unlock()
}

// ID is the ID the session is listed under.
func (s *Session) ID() string {
	s.r.mu.Lock()
	defer s.r.mu.Unlock()
	return s.id
}

// Who is the principal the session belongs to.
func (s *Session) Who() access.Principal { return s.who }

// Context is done when the session is ended or closed.
func (s *Session) Context() context.Context { return s.ctx }

// End ends the session for a reason; the first reason given stands.
// Whoever runs the session sees Context done and closes it.
func (s *Session) End(reason string) { s.cancel(ended(reason)) }

// Reason is why the session was ended, or "" if it has not been.
func (s *Session) Reason() string { return Reason(s.ctx) }

// Reason is why the session whose Context ctx is was ended, or "" if it
// has not been.
func Reason(ctx context.Context) string {
	if e, ok := errors.AsType[ended](context.Cause(ctx)); ok {
		return string(e)
	}
	return ""
}

// Close takes the session off the lists and frees its slot.
func (s *Session) Close() {
	r := s.r
	r.mu.Lock()
	if s.over {
		r.mu.Unlock()
		return
	}
	s.over = true
	delete(r.sessions, s)
	if r.active[s.class][s.conn]--; r.active[s.class][s.conn] <= 0 {
		delete(r.active[s.class], s.conn)
	}
	r.mu.Unlock()
	s.cancel(nil)
	r.wg.Done()
}
