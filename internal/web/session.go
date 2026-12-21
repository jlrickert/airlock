package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/jlrickert/airlock/internal/store"
)

const (
	sessionCookie = "airlock-session"
	// pendingCookie names a sign-in waiting for its TOTP code.
	pendingCookie = "airlock-pending"
)

// cookieName is a cookie's name: with the __Host- prefix over https, so the
// browser accepts it only Secure, for this host, on path /.
func (s *Server) cookieName(base string) string {
	if s.secure {
		return "__Host-" + base
	}
	return base
}

// newCookie sets a cookie for maxAge, or removes it when maxAge < 0.
func (s *Server) newCookie(base, value string, maxAge time.Duration) *http.Cookie {
	age := int(maxAge.Seconds())
	if maxAge < 0 {
		age = -1
	}
	// Secure follows base_url: plain http is allowed on loopback.
	return &http.Cookie{ //nolint:gosec // Secure is set whenever base_url is https
		Name: s.cookieName(base), Value: value, Path: "/", MaxAge: age,
		HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteLaxMode,
	}
}

func randomToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// sessionID is the stored key of a cookie value: its sha256, so the store
// never holds a value that would sign in.
func sessionID(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// background lists the pages a tab fetches by itself (polls and
// long-polls). They do not count as use, so a tab left open still lets
// the session go idle.
var background = map[string]bool{"/tunnels/lists": true, "/audit/wait": true}

// loadSession returns the session the request's cookie names, if it is
// still open. It ends one that has expired and records use at most once a
// minute, except on background requests.
func (s *Server) loadSession(r *http.Request) (store.WebSession, bool) {
	c, err := r.Cookie(s.cookieName(sessionCookie))
	if err != nil || c.Value == "" {
		return store.WebSession{}, false
	}
	id := sessionID(c.Value)
	ws, err := s.cfg.Owner.Store.GetWebSession(id)
	if err != nil {
		return store.WebSession{}, false
	}
	now := s.cfg.Now()
	if now.Sub(ws.LastSeen) > IdleTimeout || now.Sub(ws.Created) > MaxAge {
		_ = s.cfg.Owner.Store.DeleteWebSessions("", id)
		return store.WebSession{}, false
	}
	if now.Sub(ws.LastSeen) > touchEvery && !background[r.URL.Path] {
		ws.LastSeen = now
		if err := s.cfg.Owner.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
			s.cfg.Log.Warn("web session touch failed", "err", err)
		}
	}
	return ws, true
}

// openSession starts a session after a sign-in by method and sets its
// cookie. Any session the request already had is ended first, so a cookie
// set before sign-in is never promoted.
func (s *Server) openSession(w http.ResponseWriter, r *http.Request, method string) error {
	if old, ok := sessionFrom(r.Context()); ok {
		_ = s.cfg.Owner.Store.DeleteWebSessions("", old.ID)
	}
	value := randomToken()
	now := s.cfg.Now()
	ua := r.UserAgent()
	if len(ua) > 200 {
		ua = ua[:200]
	}
	ws := store.WebSession{
		ID: sessionID(value), CSRF: randomToken(), Method: method,
		Created: now, LastSeen: now, ReauthAt: now,
		Addr: addrFrom(r.Context()), UserAgent: ua,
	}
	if err := s.cfg.Owner.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
		return err
	}
	http.SetCookie(w, s.newCookie(sessionCookie, value, MaxAge))
	return nil
}

// closeSession ends the request's session and clears its cookie and
// anything the browser cached.
func (s *Server) closeSession(w http.ResponseWriter, r *http.Request) {
	if ws, ok := sessionFrom(r.Context()); ok {
		_ = s.cfg.Owner.Store.DeleteWebSessions("", ws.ID)
	}
	http.SetCookie(w, s.newCookie(sessionCookie, "", -1))
	// Local storage holds only the light or dark choice, which is kept.
	w.Header().Set("Clear-Site-Data", `"cookies", "cache"`)
}
