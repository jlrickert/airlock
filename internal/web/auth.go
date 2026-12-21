package web

import (
	"net/http"
	"sync/atomic"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// codeStepTimeout is how long a sign-in waits for its TOTP code.
const codeStepTimeout = 5 * time.Minute

// pendingLogin is a sign-in whose password was right, waiting for its TOTP
// code. It holds the opened secret, never the password.
type pendingLogin struct {
	secret []byte
	addr   string
	tries  atomic.Int32
}

type loginData struct {
	// NoPassword: no owner password is set yet.
	NoPassword bool
	// PasswordOff: the owner turned password sign-in off.
	PasswordOff bool
	// Code: the password was right; the page asks for the TOTP code.
	Code bool
	// Passkey: at least one passkey is registered.
	Passkey bool
}

func (s *Server) loginView(r *http.Request) (view, error) {
	v := s.newView(r, "Sign in", "/login")
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return v, err
	}
	n, err := s.cfg.Owner.Store.CountPasskeys()
	v.Data = loginData{NoPassword: o.PasswordHash == "", PasswordOff: !o.PasswordLogin, Passkey: n > 0}
	return v, err
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := sessionFrom(r.Context()); ok {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	v, err := s.loginView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "login", v, http.StatusOK)
}

// refuseLogin shows the sign-in page again with err's message, at the
// password step or, with code, the code step.
func (s *Server) refuseLogin(w http.ResponseWriter, r *http.Request, err error, code bool) {
	status, msg, ok := factorMessage(err)
	if !ok {
		s.fail(w, r, err)
		return
	}
	v, verr := s.loginView(r)
	if verr != nil {
		s.fail(w, r, verr)
		return
	}
	d := v.Data.(loginData)
	d.Code = code
	v.Data, v.Error = d, msg
	s.render(w, "login", v, status)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	addr := addrFrom(r.Context())
	password := r.PostFormValue("password")
	if _, err := s.checkPassword(r.Context(), addr, password); err != nil {
		s.refuseLogin(w, r, err, false)
		return
	}
	if s.askCode(w, r, password) {
		return
	}
	s.limiter.Reset(addr)
	s.signIn(w, r, "password")
}

// askCode is the TOTP step of a sign-in whose password was right: with
// TOTP on, it opens the secret, holds it for the code, and asks for the
// code. It reports whether it answered the request.
func (s *Server) askCode(w http.ResponseWriter, r *http.Request, password string) bool {
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	if o.TOTP == nil {
		return false
	}
	secret, err := s.openTOTP(r.Context(), o, password)
	if err != nil {
		s.refuseLogin(w, r, err, false)
		return true
	}
	token := randomToken()
	now := s.cfg.Now()
	s.pending.put(sessionID(token), &pendingLogin{secret: secret, addr: addrFrom(r.Context())}, now.Add(codeStepTimeout), now)
	http.SetCookie(w, s.newCookie(pendingCookie, token, codeStepTimeout))
	v, err := s.loginView(r)
	if err != nil {
		s.fail(w, r, err)
		return true
	}
	d := v.Data.(loginData)
	d.Code = true
	v.Data = d
	s.render(w, "login", v, http.StatusOK)
	return true
}

var errCodeStepGone = &errFactor{http.StatusUnauthorized, "That sign-in has expired. Enter your password again."}

func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	addr := addrFrom(r.Context())
	c, err := r.Cookie(s.cookieName(pendingCookie))
	if err != nil {
		s.refuseLogin(w, r, errCodeStepGone, false)
		return
	}
	key := sessionID(c.Value)
	p, ok := s.pending.get(key, s.cfg.Now())
	if !ok || p.addr != addr {
		s.refuseLogin(w, r, errCodeStepGone, false)
		return
	}
	if err := s.checkCode(addr, p.secret, r.PostFormValue("code")); err != nil {
		if p.tries.Add(1) >= passwd.MaxFailures {
			s.pending.del(key)
			s.refuseLogin(w, r, errCodeStepGone, false)
			return
		}
		s.refuseLogin(w, r, err, true)
		return
	}
	s.pending.del(key)
	http.SetCookie(w, s.newCookie(pendingCookie, "", -1))
	s.limiter.Reset(addr)
	s.signIn(w, r, "password+totp")
}

// signIn opens a session and goes to the overview.
func (s *Server) signIn(w http.ResponseWriter, r *http.Request, method string) {
	if err := s.openSession(w, r, method); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, SignIn, "", "", nil, "method", method)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// rehash stores the password again with the current parameters.
func (s *Server) rehash(password string) {
	h, err := passwd.Hash(password, passwd.Default)
	if err == nil {
		_, err = s.cfg.Owner.Store.UpdateOwner(func(o *store.Owner) error {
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
	s.record(r, SignOut, "", "", nil)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}
