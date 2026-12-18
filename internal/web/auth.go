package web

import (
	"context"
	"net/http"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// hashing bounds concurrent password checks: each argon2id run takes 64 MiB.
var hashing = make(chan struct{}, 2)

type loginData struct {
	// NoPassword: no owner password is set yet.
	NoPassword bool
	// PasswordOff: the owner turned password sign-in off.
	PasswordOff bool
}

func (s *Server) loginState() (store.Owner, loginData, error) {
	o, err := s.cfg.Store.GetOwner()
	return o, loginData{NoPassword: o.PasswordHash == "", PasswordOff: !o.PasswordLogin}, err
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := sessionFrom(r.Context()); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_, data, err := s.loginState()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.newView(r, "Sign in", "/login")
	v.Data = data
	s.render(w, "login", v, http.StatusOK)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	addr := addrFrom(r.Context())
	owner, data, err := s.loginState()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.newView(r, "Sign in", "/login")
	v.Data = data
	refuse := func(code int, msg string) {
		v.Error = msg
		s.render(w, "login", v, code)
	}
	if data.NoPassword || data.PasswordOff {
		refuse(http.StatusForbidden, "Password sign-in is not available.")
		return
	}
	if !s.limiter.Allow(addr) {
		s.cfg.Audit.Warn("web sign-in refused", "reason", "too many failures", "addr", addr)
		refuse(http.StatusTooManyRequests, "Too many failed sign-ins from this address. Wait a few minutes and try again.")
		return
	}
	password := r.PostFormValue("password")
	ok, stale, err := s.verify(r.Context(), owner.PasswordHash, password)
	if err != nil {
		refuse(http.StatusServiceUnavailable, "The gateway is busy. Try again in a moment.")
		return
	}
	if !ok {
		s.limiter.Fail(addr)
		s.cfg.Audit.Warn("web sign-in failed", "method", "password", "addr", addr)
		refuse(http.StatusUnauthorized, "That password is not right.")
		return
	}
	if owner.TOTP != nil {
		// TOTP sign-in arrives with TOTP enrolment; until then a stored
		// secret must not be skipped.
		refuse(http.StatusForbidden, "This gateway needs a TOTP code, which this version cannot check.")
		return
	}
	s.limiter.Reset(addr)
	if stale {
		s.rehash(password)
	}
	if err := s.openSession(w, r, "password"); err != nil {
		s.fail(w, r, err)
		return
	}
	s.cfg.Audit.Info("web sign-in", "method", "password", "addr", addr)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// verify checks a password with at most len(hashing) checks at once.
func (s *Server) verify(ctx context.Context, hash, password string) (ok, stale bool, err error) {
	select {
	case hashing <- struct{}{}:
	case <-ctx.Done():
		return false, false, ctx.Err()
	}
	defer func() { <-hashing }()
	ok, stale = passwd.Verify(hash, password, passwd.Default)
	return ok, stale, nil
}

// rehash stores the password again with the current parameters.
func (s *Server) rehash(password string) {
	h, err := passwd.Hash(password, passwd.Default)
	if err == nil {
		_, err = s.cfg.Store.UpdateOwner(func(o *store.Owner) error {
			o.PasswordHash = h
			return nil
		})
	}
	if err != nil {
		s.cfg.Log.Warn("web: password rehash failed", "err", err)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	s.closeSession(w, r)
	s.cfg.Audit.Info("web sign-out", "addr", addrFrom(r.Context()))
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
