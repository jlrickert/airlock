package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/sshkey"
)

const webSecretCanary = "web-secret-canary-55"

func TestConnectionSecretsPages(t *testing.T) {
	rm := setupRemote(t, true)
	rm.login(testPassword)
	rm.credential("key")
	hk, _ := sshkey.Generate("")
	pk, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(hk.Public))
	rm.connection("web-1", pk)

	// Both tabs list secrets; none yet.
	for _, path := range []string{"/connections/web-1", "/connections/web-1/settings"} {
		w := rm.do(req{method: "GET", path: path})
		expect(t, w, 200, `id="secrets"`, "No secrets.", `commandfor="secret-add"`, `id="secret-add"`)
		checkNoInline(t, path, w.Body.String())
	}

	// Add.
	add := url.Values{"name": {"PGPASSWORD"}, "value": {webSecretCanary}}
	seeOther(t, rm.post("/connections/web-1/secrets", add), "/connections/web-1?notice=secret-set")
	if c, _ := rm.st.GetConnection("web-1"); len(c.Secrets) != 1 {
		t.Fatalf("secrets %v", c.Secrets)
	}
	add.Set("tab", "settings")
	add.Set("name", "API_TOKEN")
	seeOther(t, rm.post("/connections/web-1/secrets", add), "/connections/web-1/settings?notice=secret-set")

	// Listed by name, never with a value, on every tab and notice.
	for _, path := range []string{"/connections/web-1?notice=secret-set", "/connections/web-1/settings", "/connections/web-1/tools", "/connections/web-1/activity", "/connections"} {
		w := rm.do(req{method: "GET", path: path})
		if w.Code != 200 || strings.Contains(w.Body.String(), webSecretCanary) {
			t.Fatalf("%s: %d, or the value is on the page", path, w.Code)
		}
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1?notice=secret-set"}), 200, "Secret saved.",
		"<code>PGPASSWORD</code>", `commandfor="secret-set-PGPASSWORD"`, `commandfor="secret-rm-PGPASSWORD"`, `type="password"`)

	// Refusals reopen the dialog, never with the value typed.
	bad := url.Values{"name": {"has-dash"}, "value": {webSecretCanary}}
	w := rm.post("/connections/web-1/secrets", bad)
	body := expectBody(t, w, http.StatusUnprocessableEntity, `id="secret-add" aria-labelledby="secret-add-title" open`, "A name is letters")
	if strings.Contains(body, webSecretCanary) {
		t.Fatal("a refused form echoed the value")
	}
	w = rm.post("/connections/web-1/secrets", url.Values{"name": {"PGPASSWORD"}, "replace": {"1"}})
	expect(t, w, http.StatusUnprocessableEntity, `id="secret-set-PGPASSWORD" aria-labelledby="secret-set-PGPASSWORD-title" open`, "Type the value.")

	// The add dialog takes several, as rows or as text; a refusal keeps
	// the names and never a value.
	rows := url.Values{"secrets_mode": {"rows"}, "secrets_key": {"ROW_A", "", "ROW_B"}, "secrets_val": {webSecretCanary + "a", "", webSecretCanary + "b"}}
	seeOther(t, rm.post("/connections/web-1/secrets", rows), "/connections/web-1?notice=secret-set")
	text := url.Values{"secrets_mode": {"text"}, "secrets": {"TEXT_A=" + webSecretCanary + "c\nTEXT_B=x"}, "tab": {"settings"}}
	seeOther(t, rm.post("/connections/web-1/secrets", text), "/connections/web-1/settings?notice=secret-set")
	k, _ := rm.srv.cfg.Owner.Vault.Keyring()
	if vals, _ := rm.st.ConnectionSecrets("web-1", k); vals["ROW_B"] != webSecretCanary+"b" || vals["TEXT_A"] != webSecretCanary+"c" || len(vals) != 6 {
		t.Fatalf("after adding a list: %d secrets", len(vals))
	}
	for _, bad := range []url.Values{
		{"secrets_mode": {"rows"}, "secrets_key": {"GOOD", "bad-name"}, "secrets_val": {webSecretCanary, webSecretCanary}},
		{"secrets_mode": {"text"}, "secrets": {"GOOD=" + webSecretCanary + "\nEMPTY="}},
		{"secrets_mode": {"rows"}, "secrets_key": {""}, "secrets_val": {""}},
	} {
		body := expectBody(t, rm.post("/connections/web-1/secrets", bad), http.StatusUnprocessableEntity, `id="secret-add" aria-labelledby="secret-add-title" open`)
		if strings.Contains(body, webSecretCanary) {
			t.Fatalf("a refused list echoed a value: %v", bad)
		}
		if _, err := rm.st.ConnectionSecrets("web-1", k); err != nil {
			t.Fatal(err)
		}
	}
	if c, _ := rm.st.GetConnection("web-1"); len(c.Secrets) != 6 {
		t.Fatalf("a refused list set some: %v", c.Secrets)
	}
	expect(t, rm.post("/connections/web-1/secrets", url.Values{"secrets_mode": {"rows"}, "secrets_key": {"KEEPNAME"}, "secrets_val": {"v"}, "secrets": {""}}), http.StatusSeeOther)
	body = expectBody(t, rm.post("/connections/web-1/secrets", url.Values{"secrets_mode": {"rows"}, "secrets_key": {"TYPED", "bad-name"}, "secrets_val": {"zz-hidden-zz", "v"}}), http.StatusUnprocessableEntity,
		`name="secrets_key" value="TYPED"`, `name="secrets_mode" value="rows"`)
	if strings.Contains(body, "zz-hidden-zz") {
		t.Fatal("a refused row kept its value")
	}
	_, _ = rm.st.DeleteConnectionSecret("web-1", "KEEPNAME")
	for _, n := range []string{"ROW_A", "ROW_B", "TEXT_A", "TEXT_B"} {
		if _, err := rm.st.DeleteConnectionSecret("web-1", n); err != nil {
			t.Fatal(err)
		}
	}

	// Replace keeps one entry.
	seeOther(t, rm.post("/connections/web-1/secrets", url.Values{"name": {"PGPASSWORD"}, "replace": {"1"}, "value": {"other"}}),
		"/connections/web-1?notice=secret-set")
	if vals, _ := rm.st.ConnectionSecrets("web-1", k); vals["PGPASSWORD"] != "other" || len(vals) != 2 {
		t.Fatalf("after replace: %d secrets", len(vals))
	}

	// Remove.
	seeOther(t, rm.post("/connections/web-1/secrets/API_TOKEN/delete", url.Values{"tab": {"settings"}}),
		"/connections/web-1/settings?notice=secret-removed")
	expect(t, rm.post("/connections/web-1/secrets/API_TOKEN/delete", nil), http.StatusNotFound)
	if !rm.audited("msg=secret_set", "target=web-1", "subject=API_TOKEN") || strings.Contains(rm.audit.String(), webSecretCanary) {
		t.Fatalf("audit:\n%s", rm.audit)
	}

	// The settings form keeps secrets it does not carry.
	upd := url.Values{"host": {"web-1.example.com"}, "port": {"22"}, "user": {"deploy"}, "credential": {"key"}, "runner_mode": {"kept"}}
	seeOther(t, rm.post("/connections/web-1", upd), "/connections/web-1/settings?notice=connection-saved")
	if c, _ := rm.st.GetConnection("web-1"); len(c.Secrets) != 1 {
		t.Fatalf("saving settings changed secrets: %v", c.Secrets)
	}

	upd.Set("runner_mode", "none")
	seeOther(t, rm.post("/connections/web-1", upd), "/connections/web-1/settings?notice=connection-saved")
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, "show in <code>ps</code> to every account")

	// Sealed: the page says so, and nothing can be set.
	rm.srv.cfg.Owner.Vault.Set(nil)
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, "The vault is sealed", `href="/vault"`)
	expect(t, rm.post("/connections/web-1/secrets", url.Values{"name": {"X"}, "value": {"y"}}), http.StatusUnprocessableEntity, "The vault is sealed.")
}
