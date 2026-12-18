package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"

	"github.com/jlrickert/airlock/internal/store"
)

const cookieName = "airlock-session"

// cookie is the session cookie's name: with the __Host- prefix over https,
// so the browser accepts it only Secure, for this host, on path /.
func (s *Server) cookie() string {
	if s.secure {
		return "__Host-" + cookieName
	}
	return cookieName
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

// loadSession returns the session the request's cookie names, if it is
// still open. It ends one that has expired and records use at most once a
// minute.
func (s *Server) loadSession(r *http.Request) (store.WebSession, bool) {
	c, err := r.Cookie(s.cookie())
	if err != nil || c.Value == "" {
		return store.WebSession{}, false
	}
	id := sessionID(c.Value)
	ws, err := s.cfg.Store.GetWebSession(id)
	if err != nil {
		return store.WebSession{}, false
	}
	now := s.cfg.Now()
	if now.Sub(ws.LastSeen) > IdleTimeout || now.Sub(ws.Created) > MaxAge {
		_ = s.cfg.Store.DeleteWebSessions("", id)
		return store.WebSession{}, false
	}
	if now.Sub(ws.LastSeen) > touchEvery {
		ws.LastSeen = now
		if err := s.cfg.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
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
		_ = s.cfg.Store.DeleteWebSessions("", old.ID)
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
	if err := s.cfg.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
		return err
	}
	// Secure follows base_url: plain http is allowed on loopback.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is set whenever base_url is https
		Name: s.cookie(), Value: value, Path: "/",
		MaxAge: int(MaxAge.Seconds()), HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// closeSession ends the request's session and clears its cookie and
// anything the browser cached.
func (s *Server) closeSession(w http.ResponseWriter, r *http.Request) {
	if ws, ok := sessionFrom(r.Context()); ok {
		_ = s.cfg.Store.DeleteWebSessions("", ws.ID)
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // matches openSession
		Name: s.cookie(), Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.secure,
		SameSite: http.SameSiteLaxMode,
	})
	// Local storage holds only the light or dark choice, which is kept.
	w.Header().Set("Clear-Site-Data", `"cookies", "cache"`)
}
