package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/sshkey"
)

func TestConnectionJSONView(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)
	rm.credential("key")
	hk, _ := sshkey.Generate("")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	rm.connection("web-1", pk)
	k, _ := rm.srv.cfg.Owner.Vault.Keyring()
	if _, err := rm.st.SetConnectionSecret("web-1", "PGPASSWORD", []byte("json-secret-canary"), k); err != nil {
		t.Fatal(err)
	}

	w := rm.do(req{method: "GET", path: "/connections/web-1/settings/json"})
	body := expectBody(t, w, 200, `aria-current="page">JSON`, `aria-current="page">Settings`, `hx-post="/connections/web-1/settings/json/check"`,
		`id="secrets"`, "Save before you switch")
	checkNoInline(t, "/connections/web-1/settings/json", body)
	for _, no := range []string{"json-secret-canary", "host_key", "&#34;secrets&#34;", "&#34;name&#34;"} {
		if strings.Contains(body, no) {
			t.Fatalf("the JSON view shows %s", no)
		}
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200, `aria-current="page">Form`, `href="/connections/web-1/settings/json"`)

	// The text round-trips: saving it as shown changes nothing.
	text := jsonOf(must(rm.st.GetConnection("web-1")))
	if !strings.Contains(html.UnescapeString(body), text) {
		t.Fatalf("page text differs from jsonOf:\n%s", text)
	}
	before := must(rm.st.GetConnection("web-1"))
	seeOther(t, rm.post("/connections/web-1/settings/json", url.Values{"json": {text}}), "/connections/web-1/settings/json?notice=connection-saved")
	after := must(rm.st.GetConnection("web-1"))
	if after.HostKey != before.HostKey || len(after.Secrets) != 1 || after.Roots["logs"] != "/var/log" || after.Created != before.Created {
		t.Fatalf("a round trip changed the connection: %+v", after)
	}

	// An edit saves.
	var m map[string]any
	_ = json.Unmarshal([]byte(text), &m)
	m["description"], m["vars"], m["tags"] = "edited as JSON", map[string]string{"APP": "/srv"}, []string{"web"}
	b, _ := json.Marshal(m)
	seeOther(t, rm.post("/connections/web-1/settings/json", url.Values{"json": {string(b)}}), "/connections/web-1/settings/json?notice=connection-saved")
	if c := must(rm.st.GetConnection("web-1")); c.Description != "edited as JSON" || c.Vars["APP"] != "/srv" || c.Tags[0] != "web" {
		t.Fatalf("edit not saved: %+v", c)
	}

	// The live check: valid, a syntax error with its line, the store's rules.
	expect(t, rm.post("/connections/web-1/settings/json/check", url.Values{"json": {text}}), 200, "Valid")
	expect(t, rm.post("/connections/web-1/settings/json/check", url.Values{"json": {"{\n  \"host\": \"x\",\n}"}}), 200, "1 problem", "Line 3")
	expect(t, rm.post("/connections/web-1/settings/json/check", url.Values{"json": {strings.Replace(text, `"runner_mode": "kept"`, `"runner_mode": "often"`, 1)}}), 200,
		"runner_mode must be kept, ephemeral or none")
	expect(t, rm.post("/connections/web-1/settings/json/check", url.Values{"json": {`{"port": "22"}`}}), 200, "port must be a number")
	expect(t, rm.post("/connections/web-1/settings/json/check", url.Values{"json": {`{"colour": 1}`}}), 200, `There is no field &#34;colour&#34;`)

	// Refusals keep the text as typed.
	for _, bad := range []struct{ text, want string }{
		{strings.Replace(text, `"credential": "key"`, `"credential": "nope"`, 1), "nope"},
		{`{"name": "web-2", "host": "h"}`, "Leave out &#34;name&#34;"},
		{`{"host_key": "ssh-ed25519 AAAA"}`, "the host key changes only by reading it again"},
		{`{"secrets": {"X": "y"}}`, "secrets are set in the Secrets section"},
		{`not json`, "Line 1"},
	} {
		w := rm.post("/connections/web-1/settings/json", url.Values{"json": {bad.text}})
		esc := html.EscapeString(bad.text)
		expect(t, w, http.StatusUnprocessableEntity, bad.want, esc[:min(10, len(esc))])
	}
	if c := must(rm.st.GetConnection("web-1")); c.HostKey != before.HostKey || c.Credential != "key" || len(c.Secrets) != 1 {
		t.Fatalf("a refusal changed the connection: %+v", c)
	}

	// Shells on needs a recent full sign-in, as in the form.
	m["allow_shell"] = true
	b, _ = json.Marshal(m)
	rm.stale()
	reauthRedirect(t, rm.post("/connections/web-1/settings/json", url.Values{"json": {string(b)}}))
	if must(rm.st.GetConnection("web-1")).AllowShell {
		t.Fatal("a stale session turned shells on")
	}
	rm.refresh()
	seeOther(t, rm.post("/connections/web-1/settings/json", url.Values{"json": {string(b)}}), "/connections/web-1/settings/json?notice=connection-saved")
	if !must(rm.st.GetConnection("web-1")).AllowShell {
		t.Fatal("allow_shell not saved")
	}
}

// A connection named like a tab still gets its own tabs.
func TestConnectionTabNames(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)
	rm.credential("key")
	hk, _ := sshkey.Generate("")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	for _, name := range []string{"settings", "secrets", "tools"} {
		rm.connection(name, pk)
		expect(t, rm.do(req{method: "GET", path: "/connections/" + name}), 200, `aria-current="page">Overview`)
		expect(t, rm.do(req{method: "GET", path: "/connections/" + name + "/tools"}), 200, `aria-current="page">Tools`)
		expect(t, rm.do(req{method: "GET", path: "/connections/" + name + "/activity"}), 200, `aria-current="page">Activity`)
	}
}
