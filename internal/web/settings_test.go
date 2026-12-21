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
	rm.credential("key")

	// Every page, the sign-in page too, says the theme and scheme on <html>.
	expect(t, rm.do(req{method: "GET", path: "/"}), 200, `<html lang="en" data-theme="airlock" data-scheme="system">`,
		`<meta name="color-scheme" content="light dark">`, `href="/settings">Settings`)
	w := rm.do(req{method: "GET", path: "/settings"})
	body := expectBody(t, w, 200, `aria-current="page">Settings`, `<a href="/settings" id="tab-appearance" aria-current="page">Appearance`,
		`<a href="/settings/connections" id="tab-connections">New connections`, `action="/settings/appearance"`, `data-theme="kanagawa-dragon" data-scheme="dark"`)
	checkNoInline(t, "/settings", body)
	if strings.Contains(body, `action="/settings/connections"`) || strings.Contains(body, "<dialog") {
		t.Fatal("the Appearance tab shows more than its form")
	}
	body = expectBody(t, rm.do(req{method: "GET", path: "/settings/connections"}), 200,
		`<a href="/settings/connections" id="tab-connections" aria-current="page">New connections`, `action="/settings/connections"`, `href="/connections/new"`)
	checkNoInline(t, "/settings/connections", body)
	if strings.Contains(body, `action="/settings/appearance"`) {
		t.Fatal("the New connections tab shows the appearance form")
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

	// New connection defaults, and the New connection form starts from them.
	nc := url.Values{"runner_mode": {"ephemeral"}, "user": {"deploy"}, "port": {"2222"}, "credential": {"key"},
		"new_tags": {"web dev"}, "roots": {"logs=/var/log/app"}}
	seeOther(t, rm.post("/settings/connections", nc), "/settings/connections?notice=settings-saved")
	d := rm.st.Settings().NewConnection
	if d.RunnerMode != store.RunnerEphemeral || d.User != "deploy" || d.Port != 2222 || d.Credential != "key" || len(d.Tags) != 2 || d.Roots["logs"] != "/var/log/app" {
		t.Fatalf("defaults %+v", d)
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/new"}), 200, `value="ephemeral" checked`, `name="user" value="deploy"`,
		`name="port" value="2222"`, `<option value="key" selected>`, `name="tags" value="web" checked`, "logs=/var/log/app")
	bad := url.Values{"port": {"seventy"}}
	expect(t, rm.post("/settings/connections", bad), http.StatusUnprocessableEntity, `aria-current="page">New connections`, "The port is a number", `value="seventy"`)
	expect(t, rm.post("/settings/connections", url.Values{"credential": {"nope"}}), http.StatusUnprocessableEntity, `aria-current="page">New connections`, "nope")
	// Shells on by default needs a recent sign-in.
	nc.Set("allow_shell", "1")
	rm.stale()
	reauthRedirect(t, rm.post("/settings/connections", nc))
	if rm.st.Settings().NewConnection.AllowShell {
		t.Fatal("a stale session turned shells on by default")
	}
	rm.refresh()
	seeOther(t, rm.post("/settings/connections", nc), "/settings/connections?notice=settings-saved")
	if !rm.st.Settings().NewConnection.AllowShell {
		t.Fatal("allow_shell not saved")
	}
}
