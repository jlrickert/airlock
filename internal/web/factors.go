package web

import (
	"context"
	"errors"
	"net/http"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// slow bounds concurrent argon2id runs (password checks): each takes 64 MiB.
var slow = make(chan struct{}, 2)

func runSlow[T any](ctx context.Context, fn func() T) (T, error) {
	select {
	case slow <- struct{}{}:
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
	defer func() { <-slow }()
	return fn(), nil
}

// errFactor is a refused password; its text is for the page.
type errFactor struct {
	code int
	msg  string
}

func (e *errFactor) Error() string { return e.msg }

var (
	errBusy        = &errFactor{http.StatusServiceUnavailable, "The gateway is busy. Try again in a moment."}
	errThrottled   = &errFactor{http.StatusTooManyRequests, "Too many failed attempts from this address. Wait a few minutes and try again."}
	errBadPassword = &errFactor{http.StatusUnauthorized, "That password is not right."}
	errNoPassword  = &errFactor{http.StatusForbidden, "Password sign-in is not available."}
)

// checkPassword verifies the owner's password for addr, counting a failure
// against it. It returns the owner as read, and whether the hash should be
// upgraded.
func (s *Server) checkPassword(ctx context.Context, addr, password string) (store.Owner, error) {
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return o, err
	}
	if o.PasswordHash == "" {
		return o, errNoPassword
	}
	if !s.limiter.Allow(addr) {
		s.authFailed(addr, "password", errTooMany)
		return o, errThrottled
	}
	type result struct{ ok, stale bool }
	res, err := runSlow(ctx, func() result {
		ok, stale := passwd.Verify(o.PasswordHash, password, passwd.Default)
		return result{ok, stale}
	})
	if err != nil {
		return o, errBusy
	}
	if !res.ok {
		s.limiter.Fail(addr)
		s.authFailed(addr, "password", errWrongPassword)
		return o, errBadPassword
	}
	if res.stale {
		s.rehash(password)
	}
	return o, nil
}

// checkFactors is a full sign-in on a form: the password. It returns the owner.
func (s *Server) checkFactors(r *http.Request) (store.Owner, error) {
	addr := addrFrom(r.Context())
	o, err := s.checkPassword(r.Context(), addr, r.PostFormValue("password"))
	return o, err
}

// factorMessage is what a page says about err, and its status code.
func factorMessage(err error) (int, string, bool) {
	var fe *errFactor
	if errors.As(err, &fe) {
		return fe.code, fe.msg, true
	}
	return 0, "", false
}
