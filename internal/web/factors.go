package web

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/totp"
)

// totpPurpose is the AAD purpose the TOTP secret is sealed under.
const totpPurpose = "totp"

const (
	// maxWrongCodes wrong TOTP codes from all addresses together within
	// passwd.FailureWindow stop code checks until the window passes.
	maxWrongCodes = 30
	// codeBudget is the key all wrong codes count under.
	codeBudget = "totp"
)

// slow bounds concurrent argon2id runs (password checks, sealing and
// opening): each takes 64 MiB.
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

// holder keeps short-lived values in memory by key: a sign-in waiting for
// its code, a TOTP secret waiting to be confirmed. They are lost on restart,
// which only means starting that step again.
type holder[T any] struct {
	mu sync.Mutex
	m  map[string]held[T]
	// max bounds the holder; zero means maxHeld.
	max int
}

type held[T any] struct {
	v       T
	expires time.Time
}

// maxHeld bounds a holder; past it the oldest entries go.
const maxHeld = 64

func (h *holder[T]) put(key string, v T, expires, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil {
		h.m = map[string]held[T]{}
	}
	for k, e := range h.m {
		if !now.Before(e.expires) {
			delete(h.m, k)
		}
	}
	limit := h.max
	if limit == 0 {
		limit = maxHeld
	}
	for len(h.m) >= limit {
		var oldest string
		for k, e := range h.m {
			if oldest == "" || e.expires.Before(h.m[oldest].expires) {
				oldest = k
			}
		}
		delete(h.m, oldest)
	}
	h.m[key] = held[T]{v, expires}
}

func (h *holder[T]) get(key string, now time.Time) (T, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.m[key]
	if !ok || !now.Before(e.expires) {
		delete(h.m, key)
		var zero T
		return zero, false
	}
	return e.v, true
}

func (h *holder[T]) del(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.m, key)
}

// errFactor is a refused password or code; its text is for the page.
type errFactor struct {
	code int
	msg  string
}

func (e *errFactor) Error() string { return e.msg }

var (
	errBusy        = &errFactor{http.StatusServiceUnavailable, "The gateway is busy. Try again in a moment."}
	errThrottled   = &errFactor{http.StatusTooManyRequests, "Too many failed attempts from this address. Wait a few minutes and try again."}
	errBadPassword = &errFactor{http.StatusUnauthorized, "That password is not right."}
	errBadCode     = &errFactor{http.StatusUnauthorized, "That code is not right. Codes change every 30 seconds; a code works once."}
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
	if o.PasswordHash == "" || !o.PasswordLogin {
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

// openTOTP decrypts the owner's TOTP secret with the password.
func (s *Server) openTOTP(ctx context.Context, o store.Owner, password string) ([]byte, error) {
	type result struct {
		secret []byte
		err    error
	}
	res, err := runSlow(ctx, func() result {
		sec, err := passwd.Open(password, totpPurpose, o.TOTP)
		return result{sec, err}
	})
	if err != nil {
		return nil, errBusy
	}
	return res.secret, res.err
}

// sealTOTP encrypts a TOTP secret with the password.
func sealTOTP(ctx context.Context, password string, secret []byte) (*passwd.Sealed, error) {
	type result struct {
		sealed *passwd.Sealed
		err    error
	}
	res, err := runSlow(ctx, func() result {
		sealed, err := passwd.Seal(password, totpPurpose, secret)
		return result{sealed, err}
	})
	if err != nil {
		return nil, errBusy
	}
	return res.sealed, res.err
}

var errReplay = errors.New("code already used")

// checkCode verifies a TOTP code for addr and records its step, so it is
// not accepted again.
func (s *Server) checkCode(addr string, secret []byte, code string) error {
	if !s.limiter.Allow(addr) {
		return errThrottled
	}
	// Codes are also limited in total, so guessing from many addresses
	// (with the password already known) gets no further.
	if !s.codes.Allow(codeBudget) {
		s.authFailed(addr, "totp", errTooManyCodes)
		return errThrottled
	}
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return err
	}
	step, ok := totp.Verify(secret, code, s.cfg.Now(), o.TOTPLastStep)
	if ok {
		_, err = s.cfg.Owner.Store.UpdateOwner(func(o *store.Owner) error {
			if step <= o.TOTPLastStep {
				return errReplay
			}
			o.TOTPLastStep = step
			return nil
		})
		if err == nil {
			return nil
		}
		if !errors.Is(err, errReplay) {
			return err
		}
	}
	s.limiter.Fail(addr)
	s.codes.Fail(codeBudget)
	s.authFailed(addr, "totp", errWrongCode)
	return errBadCode
}

// checkFactors is a full sign-in on a form: the password, and the TOTP
// code when TOTP is on. It returns the owner and the opened TOTP secret, if
// any.
func (s *Server) checkFactors(r *http.Request) (store.Owner, []byte, error) {
	addr := addrFrom(r.Context())
	o, err := s.checkPassword(r.Context(), addr, r.PostFormValue("password"))
	if err != nil || o.TOTP == nil {
		return o, nil, err
	}
	secret, err := s.openTOTP(r.Context(), o, r.PostFormValue("password"))
	if err != nil {
		return o, nil, err
	}
	if err := s.checkCode(addr, secret, r.PostFormValue("code")); err != nil {
		return o, nil, err
	}
	return o, secret, nil
}

// factorMessage is what a page says about err, and its status code.
func factorMessage(err error) (int, string, bool) {
	var fe *errFactor
	if errors.As(err, &fe) {
		return fe.code, fe.msg, true
	}
	return 0, "", false
}
