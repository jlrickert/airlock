package web

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
)

const (
	testPassword = "correct horse battery"
	testOrigin   = "http://localhost:8444"
)

// hashOnce keeps the 64 MiB argon2id hash out of every test.
var hashOnce = sync.OnceValue(func() string {
	h, err := passwd.Hash(testPassword, passwd.Default)
	if err != nil {
		panic(err)
	}
	return h
})

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type harness struct {
	t     *testing.T
	st    *store.Store
	srv   *Server
	h     http.Handler
	clock *clock
	audit *bytes.Buffer
	// ring holds the same records, for the pages that read them.
	ring *audit.Ring
	// cookie is the session cookie; jar holds the others by name.
	cookie *http.Cookie
	jar    map[string]*http.Cookie
}

func setup(t *testing.T, mod func(*Config)) *harness {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "airlock.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.UpdateOwner(func(o *store.Owner) error {
		o.PasswordHash = hashOnce()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)}
	var records bytes.Buffer
	ring := audit.NewRing(200)
	cfg := Config{
		Owner: &owner.Service{
			Store: st, Vault: &vault.State{}, Now: c.now,
			Audit: audit.NewLog(ring.Handler(slog.NewTextHandler(&records, nil))),
		},
		BaseURL: testOrigin, Version: "test", Now: c.now, Records: ring,
	}
	if mod != nil {
		mod(&cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, st: st, srv: srv, h: srv.Handler(), clock: c, audit: &records, ring: ring, jar: map[string]*http.Cookie{}}
}

type req struct {
	method, path string
	form         url.Values
	// json is a JSON body, as passkey.js sends.
	json   any
	header map[string]string
	remote string
	// body and contentType are any other body, such as a multipart form.
	body        io.Reader
	contentType string
}

func (h *harness) do(r req) *httptest.ResponseRecorder {
	h.t.Helper()
	var body io.Reader
	if r.form != nil {
		body = strings.NewReader(r.form.Encode())
	}
	if r.json != nil {
		data, err := json.Marshal(r.json)
		if err != nil {
			h.t.Fatal(err)
		}
		body = bytes.NewReader(data)
	}
	if r.body != nil {
		body = r.body
	}
	hr := httptest.NewRequest(r.method, r.path, body)
	if r.contentType != "" {
		hr.Header.Set("Content-Type", r.contentType)
	}
	if r.form != nil {
		hr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if r.json != nil {
		hr.Header.Set("Content-Type", "application/json")
	}
	if r.method != http.MethodGet {
		hr.Header.Set("Origin", testOrigin)
		hr.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	if r.remote != "" {
		hr.RemoteAddr = r.remote
	}
	for k, v := range r.header {
		if v == "" {
			hr.Header.Del(k)
		} else {
			hr.Header.Set(k, v)
		}
	}
	if h.cookie != nil {
		hr.AddCookie(h.cookie)
	}
	for _, c := range h.jar {
		hr.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.h.ServeHTTP(w, hr)
	for _, c := range w.Result().Cookies() {
		switch {
		case strings.HasSuffix(c.Name, sessionCookie) && c.MaxAge < 0:
			h.cookie = nil
		case strings.HasSuffix(c.Name, sessionCookie):
			h.cookie = c
		case c.MaxAge < 0:
			delete(h.jar, c.Name)
		default:
			h.jar[c.Name] = c
		}
	}
	return w
}

// audited reports whether one audit record holds all of parts.
func (h *harness) audited(parts ...string) bool {
	for line := range strings.Lines(h.audit.String()) {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(line, p)
		}
		if all {
			return true
		}
	}
	return false
}

func (h *harness) login(password string) *httptest.ResponseRecorder {
	h.t.Helper()
	return h.do(req{method: "POST", path: "/login", form: url.Values{"password": {password}}})
}

func (h *harness) csrf() string {
	h.t.Helper()
	ws, err := h.st.GetWebSession(sessionID(h.cookie.Value))
	if err != nil {
		h.t.Fatal(err)
	}
	return ws.CSRF
}

func expect(t *testing.T, w *httptest.ResponseRecorder, code int, contains ...string) {
	t.Helper()
	if w.Code != code {
		t.Fatalf("status %d, want %d; body:\n%s", w.Code, code, w.Body.String())
	}
	for _, c := range contains {
		if !strings.Contains(w.Body.String(), c) {
			t.Fatalf("body lacks %q:\n%s", c, w.Body.String())
		}
	}
}

// expectBody is expect, returning the body.
func expectBody(t *testing.T, w *httptest.ResponseRecorder, code int, contains ...string) string {
	t.Helper()
	expect(t, w, code, contains...)
	return w.Body.String()
}

func seeOther(t *testing.T, w *httptest.ResponseRecorder, to string) {
	t.Helper()
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != to {
		t.Fatalf("got %d to %q, want 303 to %q; body:\n%s", w.Code, w.Header().Get("Location"), to, w.Body)
	}
}

func TestSignInAndOut(t *testing.T) {
	h := setup(t, nil)

	w := h.do(req{method: "GET", path: "/"})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("anonymous overview: %d %q", w.Code, w.Header().Get("Location"))
	}
	expect(t, h.do(req{method: "GET", path: "/login"}), 200, `autocomplete="current-password"`, "Sign in")

	expect(t, h.login("wrong password!"), http.StatusUnauthorized, "not right")
	if h.cookie != nil {
		t.Fatal("a failed sign-in set a cookie")
	}

	w = h.login(testPassword)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("sign-in: %d %q\n%s", w.Code, w.Header().Get("Location"), w.Body)
	}
	c := h.cookie
	if c == nil || c.Name != "airlock-session" || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Secure {
		t.Fatalf("cookie %+v", c)
	}
	ws, err := h.st.GetWebSession(sessionID(c.Value))
	if err != nil || ws.Method != "password" || ws.CSRF == "" {
		t.Fatalf("stored session %+v, %v", ws, err)
	}
	expect(t, h.do(req{method: "GET", path: "/"}), 200, "Overview", "No connection is blocked", ws.CSRF, "sealed")
	if !h.audited("msg=web_signin", "method=password", "ok=true") {
		t.Fatalf("audit: %s", h.audit)
	}

	// Signing out needs the session's CSRF token.
	expect(t, h.do(req{method: "POST", path: "/logout", form: url.Values{}}), http.StatusForbidden)
	expect(t, h.do(req{method: "POST", path: "/logout", form: url.Values{"csrf": {"nope"}}}), http.StatusForbidden)
	w = h.do(req{method: "POST", path: "/logout", form: url.Values{"csrf": {ws.CSRF}}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Clear-Site-Data") == "" {
		t.Fatalf("sign-out: %d %v", w.Code, w.Header())
	}
	if h.cookie != nil {
		t.Fatal("sign-out kept the cookie")
	}
	if _, err := h.st.GetWebSession(ws.ID); err == nil {
		t.Fatal("sign-out kept the session")
	}
	// The old cookie no longer works.
	h.cookie = c
	if w := h.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatalf("old cookie: %d", w.Code)
	}
}

func TestCSRFHeader(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	w := h.do(req{method: "POST", path: "/logout", header: map[string]string{"X-CSRF-Token": h.csrf()}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("logout with header: %d", w.Code)
	}
}

func TestSignInReplacesSession(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	first := sessionID(h.cookie.Value)
	h.login(testPassword)
	if _, err := h.st.GetWebSession(first); err == nil {
		t.Fatal("the session before sign-in survived it")
	}
}

func TestLimiter(t *testing.T) {
	h := setup(t, nil)
	for range passwd.MaxFailures {
		expect(t, h.login("wrong password!"), http.StatusUnauthorized)
	}
	expect(t, h.login(testPassword), http.StatusTooManyRequests, "Too many")
	// Another address is not held back.
	w := h.do(req{method: "POST", path: "/login", form: url.Values{"password": {testPassword}}, remote: "192.0.2.9:4000"})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("other address: %d", w.Code)
	}
	h.cookie = nil
	h.clock.add(passwd.FailureWindow + time.Second)
	if w := h.login(testPassword); w.Code != http.StatusSeeOther {
		t.Fatalf("after the window: %d", w.Code)
	}
}

func TestCrossOrigin(t *testing.T) {
	h := setup(t, nil)
	form := url.Values{"password": {testPassword}}
	for name, hdr := range map[string]map[string]string{
		"foreign origin":     {"Origin": "https://evil.example.com", "Sec-Fetch-Site": ""},
		"null origin":        {"Origin": "null", "Sec-Fetch-Site": ""},
		"no origin":          {"Origin": "", "Sec-Fetch-Site": ""},
		"cross-site fetch":   {"Origin": "", "Sec-Fetch-Site": "cross-site"},
		"same-site fetch":    {"Origin": "", "Sec-Fetch-Site": "same-site"},
		"other scheme":       {"Origin": "https://localhost:8444", "Sec-Fetch-Site": ""},
		"other port":         {"Origin": "http://localhost:8445", "Sec-Fetch-Site": ""},
		"cross-site post nv": {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"},
	} {
		t.Run(name, func(t *testing.T) {
			w := h.do(req{method: "POST", path: "/login", form: form, header: hdr})
			expect(t, w, http.StatusForbidden)
			if h.cookie != nil {
				t.Fatal("signed in")
			}
		})
	}
	// A cross-site subresource or fetch of a page is refused; a link that
	// navigates to it is not.
	expect(t, h.do(req{method: "GET", path: "/login", header: map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"}}), http.StatusForbidden)
	expect(t, h.do(req{method: "GET", path: "/login", header: map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}}), http.StatusOK)
	expect(t, h.do(req{method: "GET", path: "/login", header: map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe"}}), http.StatusForbidden)
}

// TestNullOrigin: a browser may send "Origin: null" on its own form post;
// Fetch Metadata then decides.
func TestNullOrigin(t *testing.T) {
	h := setup(t, nil)
	w := h.do(req{method: "POST", path: "/login", form: url.Values{"password": {testPassword}},
		header: map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("same-origin post with Origin null: %d", w.Code)
	}
}

func TestAllowedCIDRs(t *testing.T) {
	h := setup(t, func(c *Config) {
		c.AllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	})
	expect(t, h.do(req{method: "GET", path: "/login", remote: "10.1.2.3:5000"}), 200)
	expect(t, h.do(req{method: "GET", path: "/login", remote: "198.51.100.7:5000"}), http.StatusForbidden)
	// A client cannot claim an address; a trusted proxy can.
	expect(t, h.do(req{method: "GET", path: "/login", remote: "198.51.100.7:5000", header: map[string]string{"X-Forwarded-For": "10.1.2.3"}}), http.StatusForbidden)
	expect(t, h.do(req{method: "GET", path: "/login", remote: "192.0.2.1:5000", header: map[string]string{"X-Forwarded-For": "10.1.2.3"}}), 200)
	expect(t, h.do(req{method: "GET", path: "/login", remote: "192.0.2.1:5000", header: map[string]string{"X-Forwarded-For": "10.1.2.3, 198.51.100.7"}}), http.StatusForbidden)
}

func TestSessionExpiry(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	c := h.cookie

	// Use within the idle timeout keeps the session open…
	for range 6 {
		h.clock.add(IdleTimeout - time.Minute)
		expect(t, h.do(req{method: "GET", path: "/"}), 200)
	}
	// …until its maximum age.
	h.clock.add(IdleTimeout - time.Minute)
	if w := h.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatalf("past max age: %d", w.Code)
	}
	if _, err := h.st.GetWebSession(sessionID(c.Value)); err == nil {
		t.Fatal("an expired session was kept")
	}

	h.login(testPassword)
	h.clock.add(IdleTimeout + time.Second)
	if w := h.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatalf("past idle timeout: %d", w.Code)
	}
}

// A tab polling in the background does not keep a session open.
func TestBackgroundPollsDoNotTouch(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	for range 4 {
		h.clock.add(IdleTimeout / 4)
		h.do(req{method: "GET", path: "/tunnels/lists"})
		h.do(req{method: "GET", path: "/audit/wait"})
	}
	h.clock.add(time.Second)
	if w := h.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatalf("polls kept the session open: %d", w.Code)
	}
}

func TestHTMXUnauthorized(t *testing.T) {
	h := setup(t, nil)
	w := h.do(req{method: "GET", path: "/", header: map[string]string{"HX-Request": "true"}})
	if w.Code != http.StatusUnauthorized || w.Header().Get("HX-Redirect") != "/login" {
		t.Fatalf("htmx without session: %d %v", w.Code, w.Header())
	}
}

func TestPasswordStates(t *testing.T) {
	h := setup(t, nil)
	if _, err := h.st.UpdateOwner(func(o *store.Owner) error {
		o.PasswordHash = ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	expect(t, h.do(req{method: "GET", path: "/login"}), 200, "airlockd owner set-password")
	expect(t, h.login(testPassword), http.StatusForbidden)
}

func TestStaleHashUpgraded(t *testing.T) {
	h := setup(t, nil)
	weak, err := passwd.Hash(testPassword, passwd.Params{Memory: 8 * 1024, Time: 1, Threads: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.UpdateOwner(func(o *store.Owner) error {
		o.PasswordHash = weak
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if w := h.login(testPassword); w.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", w.Code)
	}
	o, _ := h.st.GetOwner()
	if ok, stale := passwd.Verify(o.PasswordHash, testPassword, passwd.Default); !ok || stale {
		t.Fatalf("hash not upgraded: ok=%v stale=%v", ok, stale)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := setup(t, nil)
	w := h.do(req{method: "GET", path: "/login"})
	hd := w.Header()
	for k, want := range map[string]string{
		"Content-Security-Policy":      csp,
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "same-origin",
		"Cache-Control":                "no-store",
	} {
		if hd.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, hd.Get(k), want)
		}
	}
	for _, d := range []string{"script-src 'self';", "frame-ancestors 'none'", "base-uri 'none'", "object-src 'none'", "form-action 'self'"} {
		if !strings.Contains(csp, d) {
			t.Errorf("CSP lacks %s", d)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Error("CSP allows unsafe-*")
	}
	if hd.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over http")
	}
}

func TestHTTPS(t *testing.T) {
	h := setup(t, func(c *Config) { c.BaseURL = "https://airlock.example.com:8444/" })
	w := h.do(req{method: "POST", path: "/login", form: url.Values{"password": {testPassword}},
		header: map[string]string{"Origin": "https://airlock.example.com:8444"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	if c := h.cookie; c.Name != "__Host-airlock-session" || !c.Secure || c.Path != "/" || c.Domain != "" {
		t.Fatalf("cookie %+v", c)
	}
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Error("no HSTS over https")
	}
}

func TestNotFound(t *testing.T) {
	h := setup(t, nil)
	expect(t, h.do(req{method: "GET", path: "/nope"}), http.StatusNotFound, "There is no page")
}

// inlineScript finds script without src and event-handler attributes.
var (
	scriptTag   = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	handlerAttr = regexp.MustCompile(`(?i)<[^>]+\son[a-z]+\s*=`)
	styleAttr   = regexp.MustCompile(`(?i)<[^>]+\sstyle\s*=`)
	hxOn        = regexp.MustCompile(`(?i)\s(data-)?hx-on`)
)

func checkNoInline(t *testing.T, page, body string) {
	t.Helper()
	for _, tag := range scriptTag.FindAllString(body, -1) {
		if !strings.Contains(tag, " src=") {
			t.Errorf("%s: inline script %s", page, tag)
		}
	}
	for _, re := range []*regexp.Regexp{handlerAttr, styleAttr, hxOn} {
		if m := re.FindString(body); m != "" {
			t.Errorf("%s: %s", page, m)
		}
	}
	if strings.Contains(body, "<style") {
		t.Errorf("%s: inline <style>", page)
	}
}

func TestNoInlineScript(t *testing.T) {
	h := setup(t, nil)
	pages := map[string]string{}
	pages["login"] = h.do(req{method: "GET", path: "/login"}).Body.String()
	pages["login refused"] = h.login("wrong password!").Body.String()
	pages["not found"] = h.do(req{method: "GET", path: "/nope"}).Body.String()
	h.login(testPassword)
	if _, _, err := h.st.TripBreaker("web-1", "auth", 0); err != nil {
		t.Fatal(err)
	}
	pages["overview"] = h.do(req{method: "GET", path: "/"}).Body.String()
	pages["security"] = h.do(req{method: "GET", path: "/security"}).Body.String()
	pages["totp setup"] = h.do(req{method: "GET", path: "/security/totp"}).Body.String()
	pages["reauth"] = h.do(req{method: "GET", path: "/reauth"}).Body.String()
	for name, body := range pages {
		if !strings.Contains(body, "<!doctype html>") {
			t.Fatalf("%s: not a page:\n%s", name, body)
		}
		checkNoInline(t, name, body)
	}
	if !strings.Contains(pages["overview"], "web-1") {
		t.Fatal("overview lacks the blocked connection")
	}
}
