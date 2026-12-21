package web

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/store"
)

// session returns the harness's stored session.
func (h *harness) session() store.WebSession {
	h.t.Helper()
	ws, err := h.st.GetWebSession(sessionID(h.cookie.Value))
	if err != nil {
		h.t.Fatal(err)
	}
	return ws
}

func (h *harness) post(path string, form url.Values) *httptest.ResponseRecorder {
	h.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	if h.cookie != nil {
		form.Set("csrf", h.session().CSRF)
	}
	return h.do(req{method: "POST", path: path, form: form})
}

func TestChangePassword(t *testing.T) {
	h := setup(t, nil)
	other := setup(t, nil)
	other.st, other.srv, other.h = h.st, h.srv, h.h
	other.login(testPassword)

	h.login(testPassword)
	const newPassword = "a brand new owner password"
	form := func(cur, nw, again string) url.Values {
		return url.Values{"password": {cur}, "new_password": {nw}, "confirm_password": {again}}
	}
	expect(t, h.post("/security/password", form(testPassword, newPassword, "different")), http.StatusUnprocessableEntity, "do not match")
	expect(t, h.post("/security/password", form(testPassword, "short", "short")), http.StatusUnprocessableEntity, "at least 12")
	expect(t, h.post("/security/password", form("wrong password!", newPassword, newPassword)), http.StatusUnauthorized, "password is not right")
	w := h.post("/security/password", form(testPassword, newPassword, newPassword))
	if w.Code != http.StatusSeeOther {
		t.Fatalf("change: %d %s", w.Code, w.Body)
	}
	expect(t, h.do(req{method: "GET", path: "/security?notice=password"}), 200, "Password changed")
	// The other session ended; this one did not.
	if w := other.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatalf("other session: %d", w.Code)
	}
	h.post("/logout", url.Values{})
	expect(t, h.login(testPassword), http.StatusUnauthorized)
	if w := h.login(newPassword); w.Code != http.StatusSeeOther {
		t.Fatalf("sign-in with the new password: %d", w.Code)
	}
}

func TestReauthAndSessions(t *testing.T) {
	h := setup(t, nil)
	other := setup(t, nil)
	other.st, other.srv, other.h = h.st, h.srv, h.h
	other.login(testPassword)
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/security/sessions"}), 200, "this session", "End all other sessions")

	// Past the window, ending a session asks to confirm first.
	h.clock.add(ReauthWindow + time.Second)
	w := h.do(req{method: "POST", path: "/security/sessions/end", form: url.Values{"csrf": {h.session().CSRF}, "id": {"others"}},
		header: map[string]string{"Referer": testOrigin + "/security"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/reauth?next=%2Fsecurity" {
		t.Fatalf("stale: %d %q", w.Code, w.Header().Get("Location"))
	}
	expect(t, h.do(req{method: "GET", path: "/reauth?next=%2Fsecurity"}), 200, "Confirm it", `name="next" value="/security"`)
	expect(t, h.post("/reauth", url.Values{"password": {"wrong password!"}, "next": {"/security"}}), http.StatusUnauthorized)
	w = h.post("/reauth", url.Values{"password": {testPassword}, "next": {"https://evil.example.com/"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
		t.Fatalf("reauth: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := h.post("/security/sessions/end", url.Values{"id": {"others"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("end others: %d %s", w.Code, w.Body)
	}
	if w := other.do(req{method: "GET", path: "/"}); w.Code != http.StatusSeeOther {
		t.Fatal("other session survived")
	}
	expect(t, h.do(req{method: "GET", path: "/"}), 200)

	// htmx is told to go to /reauth instead.
	h.clock.add(ReauthWindow + time.Second)
	w = h.do(req{method: "POST", path: "/security/sessions/end", form: url.Values{"csrf": {h.session().CSRF}, "id": {"others"}},
		header: map[string]string{"HX-Request": "true"}})
	if w.Code != http.StatusForbidden || !strings.HasPrefix(w.Header().Get("HX-Redirect"), "/reauth") {
		t.Fatalf("htmx stale: %d %v", w.Code, w.Header())
	}
}

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/security": "/security", "": "/", "https://evil.example.com": "/",
		"//evil.example.com": "/", `/\evil.example.com`: "/", "security": "/",
		"/\t/evil.example.com": "/", "/\n/evil.example.com": "/", "javascript:alert(1)": "/",
		"/security?notice=password": "/security?notice=password", "///evil.example.com": "/",
		"/%2F/evil.example.com": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q", in, got)
		}
	}
}
