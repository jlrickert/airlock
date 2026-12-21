package live

import (
	"slices"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/wire"
)

// listed returns the info of class c's listed sessions, oldest first.
func listed[T any](r *Registry, c Class) []T {
	type entry struct {
		id     string
		opened time.Time
		info   func() any
	}
	r.mu.Lock()
	var open []entry
	for s := range r.sessions {
		if s.class == c && s.id != "" {
			open = append(open, entry{s.id, s.opened, s.info})
		}
	}
	r.mu.Unlock()
	slices.SortFunc(open, func(a, b entry) int {
		if c := a.opened.Compare(b.opened); c != 0 {
			return c
		}
		return strings.Compare(a.id, b.id)
	})
	out := make([]T, 0, len(open))
	for _, e := range open {
		if v, ok := e.info().(T); ok {
			out = append(out, v)
		}
	}
	return out
}

// Tunnels lists the open tunnels, oldest first.
func (r *Registry) Tunnels() []wire.TunnelInfo { return listed[wire.TunnelInfo](r, Tunnel) }

// Shells lists the open shells, oldest first.
func (r *Registry) Shells() []wire.ShellInfo { return listed[wire.ShellInfo](r, Shell) }

// Logins lists the logins to the SSH endpoint, oldest first, each with
// how much is open on it.
func (r *Registry) Logins() []wire.LoginInfo {
	out := listed[wire.LoginInfo](r, Login)
	n := map[string]*wire.LoginInfo{}
	for i := range out {
		n[out[i].ID] = &out[i]
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for s := range r.sessions {
		l := n[s.who.Login]
		switch {
		case l == nil || s.id == "":
		case s.class == Tunnel:
			l.Tunnels++
		case s.class == Shell:
			l.Shells++
		}
	}
	return out
}
