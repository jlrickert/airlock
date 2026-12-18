package web

import (
	"context"
	"crypto/subtle"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

// csp allows the page's own files and nothing else: no inline script or
// style, no eval, no plugins, no framing, no <base>, and forms that post only
// back here. htmx compiles hx-on and other expressions with Function, which
// this refuses; the GUI uses none.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; " +
	"base-uri 'none'; object-src 'none'"

func setSecurityHeaders(h http.Header, secure bool) {
	h.Set("Content-Security-Policy", csp)
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	// Not no-referrer: under it a browser sends "Origin: null" on the GUI's
	// own form posts.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
	h.Add("Vary", "Sec-Fetch-Site, Sec-Fetch-Mode, Sec-Fetch-Dest")
	if secure {
		h.Set("Strict-Transport-Security", "max-age=63072000")
	}
}

type ctxKey int

const (
	keySession ctxKey = iota
	keyAddr
)

// sessionFrom returns the request's signed-in session, if any.
func sessionFrom(ctx context.Context) (store.WebSession, bool) {
	ws, ok := ctx.Value(keySession).(store.WebSession)
	return ws, ok
}

// addrFrom returns the client address guard found.
func addrFrom(ctx context.Context) string {
	a, _ := ctx.Value(keyAddr).(string)
	return a
}

// guard is the GUI's outer middleware, in order: the client address must be
// allowed; every answer carries the security headers; a cross-site request
// is refused unless it is a plain top-level navigation; a change must come
// from the GUI's own origin; and the session cookie, if any, is loaded.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := s.clientAddr(r)
		setSecurityHeaders(w.Header(), s.secure)
		if !s.allowedAddr(addr) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !fetchAllowed(r) {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if !safeMethod(r.Method) && !s.sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if !safeMethod(r.Method) {
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		}
		ctx := context.WithValue(r.Context(), keyAddr, addr)
		if ws, ok := s.loadSession(r); ok {
			ctx = context.WithValue(ctx, keySession, ws)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// signedIn sends a request without a session to the sign-in page, and
// checks the CSRF token on a change.
func (s *Server) signedIn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, ok := sessionFrom(r.Context())
		if !ok {
			if r.Method == http.MethodGet && r.Header.Get("HX-Request") == "" {
				http.Redirect(w, r, "/login", http.StatusSeeOther)
				return
			}
			// htmx follows a redirect inside the page; this sends the whole
			// window to sign-in instead.
			w.Header().Set("HX-Redirect", "/login")
			http.Error(w, "sign in first", http.StatusUnauthorized)
			return
		}
		if !safeMethod(r.Method) && !validCSRF(r, ws.CSRF) {
			http.Error(w, "the form has expired; load the page again", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// validCSRF compares the request's token, from the X-CSRF-Token header or
// the csrf form field, with the session's.
func validCSRF(r *http.Request, want string) bool {
	got := r.Header.Get("X-CSRF-Token")
	if got == "" {
		got = r.PostFormValue("csrf")
	}
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// fetchAllowed applies a Fetch Metadata policy: requests from the GUI itself
// or typed by the owner pass; from another site only a top-level GET
// navigation passes, so a link to the GUI still works. A browser too old to
// send the headers is let through to the origin check.
func fetchAllowed(r *http.Request) bool {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
		return true
	}
	return r.Method == http.MethodGet &&
		r.Header.Get("Sec-Fetch-Mode") == "navigate" &&
		r.Header.Get("Sec-Fetch-Dest") == "document"
}

// sameOrigin reports whether a change came from the GUI's own origin. Every
// browser sends Origin on a POST, though as "null" under some referrer
// policies; a request without a usable one is refused unless Fetch Metadata
// says it is same-origin.
func (s *Server) sameOrigin(r *http.Request) bool {
	if o := r.Header.Get("Origin"); o != "" && o != "null" {
		return strings.EqualFold(o, s.origin)
	}
	return r.Header.Get("Sec-Fetch-Site") == "same-origin"
}

// clientAddr is the address of the connection, unless that is a trusted
// proxy. A trusted proxy's X-Forwarded-For header is then read from the
// right, past any further trusted proxies, to the first address that is not
// one. Anything left of that came from the client and is not believed.
func (s *Server) clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if peer, err := netip.ParseAddr(host); err != nil || !inAny(s.cfg.TrustedProxies, peer) {
		return host
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if !inAny(s.cfg.TrustedProxies, hop) {
			return hop.Unmap().String()
		}
	}
	return host
}

func (s *Server) allowedAddr(addr string) bool {
	if len(s.cfg.AllowedCIDRs) == 0 {
		return true
	}
	a, err := netip.ParseAddr(addr)
	return err == nil && inAny(s.cfg.AllowedCIDRs, a)
}

func inAny(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
