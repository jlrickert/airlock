package web

import (
	"strings"
	"testing"
)

func TestSecurityTabs(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	for path, want := range map[string][]string{
		"/security":          {`href="/security" id="tab-signin" aria-current="page">Sign-in`, `id="passkeys"`, `id="password"`, `id="totp"`},
		"/security/sessions": {`href="/security/sessions" id="tab-sessions" aria-current="page">Sessions`, `id="sessions"`, "this session"},
	} {
		w := h.do(req{method: "GET", path: path})
		expect(t, w, 200, want...)
		checkNoInline(t, path, w.Body.String())
		if n := strings.Count(w.Body.String(), `aria-current="page"`); n != 2 { // the rail and one tab
			t.Fatalf("%s: %d current links", path, n)
		}
	}
	// Each tab shows only its own units.
	body := h.do(req{method: "GET", path: "/security"}).Body.String()
	for _, id := range []string{`id="sessions"`} {
		if strings.Contains(body, id) {
			t.Fatalf("the sign-in tab shows %s", id)
		}
	}
}
