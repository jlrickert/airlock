package web

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// fresh reports whether the session's last full sign-in is recent enough
// for a sensitive change.
func (s *Server) fresh(ws store.WebSession) bool {
	return s.cfg.Now().Sub(ws.ReauthAt) <= ReauthWindow
}

// markFresh records a full sign-in on the request's session.
func (s *Server) markFresh(r *http.Request) {
	ws, ok := sessionFrom(r.Context())
	if !ok {
		return
	}
	now := s.cfg.Now()
	ws.ReauthAt, ws.LastSeen = now, now
	if err := s.cfg.Owner.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
		s.cfg.Log.Warn("web: recording re-authentication failed", "err", err)
	}
}

// requireFresh sends a session whose last full sign-in is older than
// ReauthWindow to /reauth, and back to the page it came from afterwards.
func (s *Server) requireFresh(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.freshFor(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// freshFor reports whether the session signed in fully within
// ReauthWindow; if not, it sends it to /reauth (as requireFresh) and
// reports false. For changes that are sensitive only sometimes.
func (s *Server) freshFor(w http.ResponseWriter, r *http.Request) bool {
	ws, _ := sessionFrom(r.Context())
	if s.fresh(ws) {
		return true
	}
	back := r.URL.RequestURI()
	if r.Method != http.MethodGet {
		back = "/"
		if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" {
			back = ref.Path
		}
	}
	to := "/reauth?next=" + url.QueryEscape(safeNext(back))
	switch {
	case r.Header.Get("HX-Request") != "":
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusForbidden)
	default:
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
	return false
}

// safeNext keeps a redirect on this site: a path and query, never another
// host. Browsers drop tabs and newlines from URLs and read \ as /, so
// "/\t/evil.example.com" would leave the site; those are refused.
func safeNext(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		!strings.HasPrefix(u.Path, "/") || strings.ContainsAny(next, "\\\t\r\n") {
		return "/"
	}
	out := (&url.URL{Path: u.Path, RawQuery: u.RawQuery}).String()
	if strings.HasPrefix(out, "//") {
		return "/"
	}
	return out
}

type sessionRow struct {
	store.WebSession
	Current bool
}

type securityData struct {
	// Tab is the open tab: signin or sessions.
	Tab      string
	Tabs     []tabItem
	Sessions []sessionRow
}

// securityTabs are the Security page's tabs. A POST belongs on the tab
// that holds its form.
var securityTabs = tabSet{Base: "/security", Tabs: []tabDef{
	{"signin", "Sign-in"}, {"sessions", "Sessions"},
}}

func (s *Server) securityView(r *http.Request) (view, error) {
	v := s.newView(r, "Security", "/security")
	all, err := s.cfg.Owner.Store.ListWebSessions()
	if err != nil {
		return v, err
	}
	ws, _ := sessionFrom(r.Context())
	now := s.cfg.Now()
	d := securityData{}
	for _, x := range all {
		if now.Sub(x.LastSeen) > IdleTimeout || now.Sub(x.Created) > MaxAge {
			continue
		}
		d.Sessions = append(d.Sessions, sessionRow{x, x.ID == ws.ID})
	}
	d.Tab = securityTabs.of(r)
	d.Tabs = securityTabs.items("", d.Tab, func(key string, t *tabItem) bool {
		switch key {
		case "sessions":
			t.Count = len(d.Sessions)
		}
		return true
	})
	v.Data = d
	return v, nil
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.securityView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "security", v, http.StatusOK)
}

// refuseSecurity shows the security page again with a message.
func (s *Server) refuseSecurity(w http.ResponseWriter, r *http.Request, status int, msg string) {
	v, err := s.securityView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v.Error = msg
	s.render(w, "security", v, status)
}

// refuseFactor shows err's message on the security page, or fails.
func (s *Server) refuseFactor(w http.ResponseWriter, r *http.Request, err error) {
	if status, msg, ok := factorMessage(err); ok {
		s.refuseSecurity(w, r, status, msg)
		return
	}
	s.fail(w, r, err)
}

var errChanged = errors.New("the owner changed during the update")

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	newPassword := r.PostFormValue("new_password")
	if newPassword != r.PostFormValue("confirm_password") {
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "The new passwords do not match.")
		return
	}
	if err := passwd.Check(newPassword); err != nil {
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "The new password "+strings.TrimPrefix(err.Error(), "password ")+".")
		return
	}
	o, err := s.checkFactors(r)
	if err != nil {
		s.refuseFactor(w, r, err)
		return
	}
	hash, err := runSlow(r.Context(), func() string {
		h, _ := passwd.Hash(newPassword, passwd.Default)
		return h
	})
	if err != nil || hash == "" {
		s.refuseFactor(w, r, errBusy)
		return
	}
	if _, err := s.cfg.Owner.Store.UpdateOwner(func(x *store.Owner) error {
		if x.PasswordHash != o.PasswordHash {
			return errChanged
		}
		x.PasswordHash = hash
		return nil
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	ws, _ := sessionFrom(r.Context())
	if err := s.cfg.Owner.Store.DeleteWebSessions(ws.ID); err != nil {
		s.cfg.Log.Warn("web: ending other sessions failed", "err", err)
	}
	s.markFresh(r)
	s.limiter.Reset(addrFrom(r.Context()))
	s.record(r, PasswordSet, "", "", nil)
	redirectNotice(w, r, securityTabs.url("", "signin"), "password")
}

// endSessions ends one session by its ID, or every other one.
func (s *Server) endSessions(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	id := r.PostFormValue("id")
	switch id {
	case "":
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "Choose a session to end.")
		return
	case "others":
		if err := s.cfg.Owner.Store.DeleteWebSessions(ws.ID); err != nil {
			s.fail(w, r, err)
			return
		}
		s.record(r, SessionsEnd, "", "", nil, "which", "others")
		redirectNotice(w, r, securityTabs.url("", "sessions"), "others-ended")
		return
	case ws.ID:
		s.logout(w, r)
		return
	}
	if err := s.cfg.Owner.Store.DeleteWebSessions("", id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, SessionsEnd, "", "", nil, "which", "one")
	redirectNotice(w, r, securityTabs.url("", "sessions"), "session-ended")
}

type reauthData struct {
	Password bool
	Next     string
}

func (s *Server) reauthView(r *http.Request, next string) (view, error) {
	v := s.newView(r, "Confirm it's you", "")
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return v, err
	}
	v.Data = reauthData{
		Password: o.HasPassword(),
		Next:     safeNext(next),
	}
	return v, err
}

func (s *Server) reauthPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.reauthView(r, r.URL.Query().Get("next"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "reauth", v, http.StatusOK)
}

func (s *Server) reauth(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	if _, err := s.checkFactors(r); err != nil {
		status, msg, ok := factorMessage(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		v, verr := s.reauthView(r, next)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		v.Error = msg
		s.render(w, "reauth", v, status)
		return
	}
	s.markFresh(r)
	s.limiter.Reset(addrFrom(r.Context()))
	s.record(r, Reauth, "", "", nil, "method", "password")
	http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next went through safeNext: a local path only
}
