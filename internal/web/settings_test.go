package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

func TestSettingsPage(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)

	// Every page, the sign-in page too, says the theme and scheme on <html>.
	expect(t, rm.do(req{method: "GET", path: "/"}), 200, `<html lang="en" data-theme="airlock" data-scheme="system">`,
		`<meta name="color-scheme" content="light dark">`, `href="/settings">Settings`)
	w := rm.do(req{method: "GET", path: "/settings"})
	body := expectBody(t, w, 200, `aria-current="page">Settings`, `<a href="/settings" id="tab-appearance" aria-current="page">Appearance`,
		`action="/settings/appearance"`, `data-theme="kanagawa-dragon" data-scheme="dark"`)
	checkNoInline(t, "/settings", body)
	if strings.Contains(body, "<dialog") {
		t.Fatal("the Appearance tab shows more than its form")
	}

	// Appearance.
	seeOther(t, rm.post("/settings/appearance", url.Values{"theme": {"kanagawa"}, "scheme": {"dark"}}), "/settings?notice=settings-saved")
	expect(t, rm.do(req{method: "GET", path: "/settings?notice=settings-saved"}), 200, "Settings saved.",
		`<html lang="en" data-theme="kanagawa" data-scheme="dark">`, `<meta name="color-scheme" content="dark">`,
		`value="kanagawa" checked`, `value="dark" checked`)
	w = rm.post("/settings/appearance", url.Values{"theme": {"neon"}, "scheme": {"dark"}})
	expect(t, w, http.StatusUnprocessableEntity, `<a href="/settings" id="tab-appearance" aria-current="page">Appearance`, `role="alert">Theme must be`, `value="dark" checked`)
	if st := rm.st.Settings(); st.Theme != store.ThemeKanagawa {
		t.Fatalf("a refused theme was saved: %+v", st)
	}
	signedOut := setup(t, func(c *Config) { c.Owner.Store = rm.st })
	expect(t, signedOut.do(req{method: "GET", path: "/login"}), 200, `data-theme="kanagawa" data-scheme="dark"`)

}
