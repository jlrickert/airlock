// Package web serves the owner's GUI on its own listener: sign-in, then pages
// for what the CLI does. It is server-rendered HTML with htmx, embedded
// assets, and a Content-Security-Policy that allows no inline script.
package web

import (
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/passwd"
)

// Session lifetimes.
const (
	// IdleTimeout ends a session nobody has used for this long.
	IdleTimeout = 2 * time.Hour
	// MaxAge ends a session this long after sign-in, used or not.
	MaxAge = 12 * time.Hour
	// ReauthWindow is how recent a full sign-in must be for a sensitive
	// change.
	ReauthWindow = 5 * time.Minute
	// touchEvery limits how often a session's last use is written.
	touchEvery = time.Minute
)

// Config is what the GUI needs from airlockd.
type Config struct {
	// Owner makes the owner's changes and records them, and holds what
	// the GUI reads: the store and vault. Its
	// Audit log receives the GUI's own records too (sign-ins, factors).
	Owner *owner.Service
	Log   *slog.Logger
	// BaseURL is where browsers reach the GUI: its origin is the only one
	// whose changes are accepted, and https marks the cookie Secure.
	BaseURL string
	// AllowedCIDRs limits client addresses; empty allows any.
	AllowedCIDRs []netip.Prefix
	// TrustedProxies may name the client in X-Forwarded-For.
	TrustedProxies []netip.Prefix
	Version        string
	// Now is the clock (default time.Now).
	Now func() time.Time
}

// Server is the GUI's handler.
type Server struct {
	cfg     Config
	origin  string
	secure  bool
	limiter *passwd.Limiter
	// codes counts wrong TOTP codes from every address together.
	codes   *passwd.Limiter
	pending holder[*pendingLogin]
	enrol   holder[[]byte]
	pages   map[string]*template.Template
	etags   map[string]string
	mux     *http.ServeMux
}

// New checks the configuration and builds the GUI.
func New(cfg Config) (*Server, error) {
	if cfg.Owner == nil || cfg.Owner.Store == nil || cfg.Owner.Vault == nil {
		return nil, errors.New("web: the owner service with its store and vault is required")
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("web: base_url %q is not an http or https origin", cfg.BaseURL)
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Server{
		cfg:     cfg,
		origin:  u.Scheme + "://" + strings.ToLower(u.Host),
		secure:  u.Scheme == "https",
		limiter: passwd.NewLimiter(cfg.Now),
		codes:   passwd.NewLimiterMax(cfg.Now, maxWrongCodes),
	}
	if s.pages, err = parsePages(); err != nil {
		return nil, err
	}
	s.routes()
	return s, nil
}

func (s *Server) routes() {
	m := http.NewServeMux()
	m.Handle("GET /static/", s.staticFiles())
	m.HandleFunc("GET /login", s.loginPage)
	m.HandleFunc("POST /login", s.login)
	m.HandleFunc("POST /login/code", s.loginCode)
	page := func(pattern string, h http.HandlerFunc) { m.Handle(pattern, s.signedIn(h)) }
	page("POST /logout", s.logout)
	page("GET /{$}", s.overview)
	page("GET /reauth", s.reauthPage)
	page("POST /reauth", s.reauth)
	page("GET /security", s.securityPage)
	page("GET /security/sessions", s.securityPage)
	page("POST /security/password", s.changePassword)
	page("GET /security/totp", s.totpPage)
	page("POST /security/totp", s.enableTOTP)
	page("POST /security/totp/disable", s.disableTOTP)
	fresh := func(pattern string, h http.HandlerFunc) { m.Handle(pattern, s.signedIn(s.requireFresh(h))) }
	fresh("POST /security/sessions/end", s.endSessions)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.notFound(w, r)
	})
	s.mux = m
}

// Handler returns the GUI with its middleware: the address check, the
// security headers, cross-origin refusal, and the session.
func (s *Server) Handler() http.Handler {
	return s.guard(s.mux)
}
