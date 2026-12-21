package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

type loginData struct {
	// NoPassword: no owner password is set yet.
	NoPassword bool
}

func (s *Server) loginView(r *http.Request) (view, error) {
	v := s.newView(r, "Sign in", "/login")
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return v, err
	}
	v.Data = loginData{NoPassword: o.PasswordHash == ""}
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

// refuseLogin shows the sign-in page again with err's message.
func (s *Server) refuseLogin(w http.ResponseWriter, r *http.Request, err error) {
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
	v.Error = msg
	s.render(w, "login", v, status)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	addr := addrFrom(r.Context())
	password := r.PostFormValue("password")
	if _, err := s.checkPassword(r.Context(), addr, password); err != nil {
		s.refuseLogin(w, r, err)
		return
	}
	s.limiter.Reset(addr)
	s.signIn(w, r, "password")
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
