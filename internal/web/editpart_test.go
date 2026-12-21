package web

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
)

var idAttr = regexp.MustCompile(`\sid="([^"]+)"`)

// Each Overview dialog saves its own part and leaves the rest alone.
func TestConnectionEditParts(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)
	rm.credential("key")
	rm.credential("other")
	hk, _ := sshkey.Generate("")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	before := rm.connection("web-1", pk)

	w := rm.do(req{method: "GET", path: "/connections/web-1"})
	body := expectBody(t, w, 200, `id="edit-account"`, `id="edit-runner"`, `id="edit-tags"`, `id="edit-vars"`,
		`id="edit-roots"`, `id="edit-tunnels"`, `id="edit-shells"`, `action="/connections/web-1/edit/vars"`,
		`href="/connections/web-1?edit=vars#edit-vars"`, `commandfor="edit-vars" command="show-modal"`)
	checkNoInline(t, "/connections/web-1", body)
	if strings.Contains(body, `<dialog class="confirm wide" id="edit-vars" aria-labelledby="edit-vars-title" open`) {
		t.Fatal("a dialog is open with no ?edit=")
	}
	seen := map[string]bool{}
	for _, m := range idAttr.FindAllStringSubmatch(body, -1) {
		if seen[m[1]] {
			t.Errorf("id %q twice on the Overview", m[1])
		}
		seen[m[1]] = true
	}
	// The Settings tab is the whole form, with no part dialogs.
	if b := expectBody(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200, `name="runner_mode"`); strings.Contains(b, `id="edit-vars"`) {
		t.Fatal("the Settings tab has the Overview's dialogs")
	}

	// Without script, ?edit= opens that dialog.
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1?edit=vars"}), 200, `id="edit-vars" aria-labelledby="edit-vars-title" open`)
	if strings.Contains(expectBody(t, rm.do(req{method: "GET", path: "/connections/web-1?edit=nope"}), 200), " open>") {
		t.Fatal("an unknown part opened a dialog")
	}

	save := func(part string, form url.Values) {
		t.Helper()
		seeOther(t, rm.post("/connections/web-1/edit/"+part, form), "/connections/web-1?notice=connection-saved#"+part)
	}
	save("vars", url.Values{"vars_mode": {"rows"}, "vars_key": {"APP", ""}, "vars_val": {"/srv/app", ""}})
	c := must(rm.st.GetConnection("web-1"))
	if c.Vars["APP"] != "/srv/app" || c.Roots["logs"] != "/var/log" || c.Host != before.Host || c.Credential != "key" || c.HostKey != before.HostKey {
		t.Fatalf("vars: %+v", c)
	}
	save("runner", url.Values{"runner_mode": {"ephemeral"}})
	save("tags", url.Values{"new_tags": {"web prod"}})
	save("tunnels", url.Values{"tunnel_ports": {"5432"}, "services": {"db = port 5432"}})
	save("roots", url.Values{"roots": {"logs=/var/log\napp=/srv/app"}, "interpreters": {""}})
	c = must(rm.st.GetConnection("web-1"))
	if c.RunnerMode != "ephemeral" || len(c.Tags) != 2 || c.TunnelPorts[0] != 5432 || c.Services["db"].Port != 5432 ||
		c.Roots["app"] != "/srv/app" || c.Vars["APP"] != "/srv/app" || c.Description != before.Description {
		t.Fatalf("parts: %+v", c)
	}
	if _, err := rm.st.UpdateConnection("web-1", func(x *store.Connection) error { x.Arch = "amd64"; return nil }); err != nil {
		t.Fatal(err)
	}
	save("account", url.Values{"description": {"the web box"}, "host": {"web-9.example.com"}, "port": {"2222"}, "user": {"ops"}, "credential": {"other"}})
	c = must(rm.st.GetConnection("web-1"))
	if c.Host != "web-9.example.com" || c.Port != 2222 || c.User != "ops" || c.Credential != "other" || c.Description != "the web box" ||
		c.Arch != "" || c.HostKey != before.HostKey || c.RunnerMode != "ephemeral" {
		t.Fatalf("account: %+v", c)
	}

	// A refusal shows the Overview with that dialog open, as sent, and
	// saves nothing.
	w = rm.post("/connections/web-1/edit/account", url.Values{"host": {"web-9.example.com"}, "port": {"22"}, "user": {"ops"}, "credential": {"gone"}})
	body = expectBody(t, w, 422, `id="edit-account" aria-labelledby="edit-account-title" open`, `role="alert"`)
	if strings.Contains(body, `id="edit-vars" aria-labelledby="edit-vars-title" open`) {
		t.Fatal("the wrong dialog opened")
	}
	if must(rm.st.GetConnection("web-1")).Credential != "other" {
		t.Fatal("a refused account was saved")
	}
	w = rm.post("/connections/web-1/edit/tunnels", url.Values{"tunnel_ports": {"99999"}})
	expect(t, w, 422, `id="edit-tunnels" aria-labelledby="edit-tunnels-title" open`, "99999")
	if must(rm.st.GetConnection("web-1")).TunnelPorts[0] != 5432 {
		t.Fatal("refused ports were saved")
	}
	expect(t, rm.post("/connections/web-1/edit/nope", url.Values{}), 404)

	// Shells on needs a recent full sign-in; off does not.
	rm.stale()
	reauthRedirect(t, rm.post("/connections/web-1/edit/shells", url.Values{"allow_shell": {"1"}}))
	if must(rm.st.GetConnection("web-1")).AllowShell {
		t.Fatal("a stale session turned shells on")
	}
	rm.refresh()
	save("shells", url.Values{"allow_shell": {"1"}})
	if !must(rm.st.GetConnection("web-1")).AllowShell {
		t.Fatal("shells not turned on")
	}
	rm.stale()
	save("shells", url.Values{})
	if c := must(rm.st.GetConnection("web-1")); c.AllowShell || c.Host != "web-9.example.com" || c.Vars["APP"] != "/srv/app" {
		t.Fatalf("shells off: %+v", c)
	}
}
