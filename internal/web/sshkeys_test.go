package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestSSHKeysSection(t *testing.T) {
	// Without the endpoint and without keys, the section is not shown.
	h := setup(t, nil)
	h.login(testPassword)
	if w := h.do(req{method: "GET", path: "/security/ssh"}); strings.Contains(w.Body.String(), `id="ssh-keys"`) {
		t.Fatal("ssh keys shown with the endpoint off")
	}

	h = setup(t, func(c *Config) {
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:hostkeyfp"}
	})
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, `id="ssh-keys"`, "SHA256:hostkeyfp", "0.0.0.0:2222")
	expect(t, h.do(req{method: "GET", path: "/"}), 200, `id="ssh-endpoint"`, "SHA256:hostkeyfp")

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pk, _ := ssh.NewPublicKey(pub)
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))) + " me@laptop"

	expect(t, h.post("/security/ssh-keys", url.Values{"name": {"laptop"}, "public_key": {"nope"}}), http.StatusUnprocessableEntity, "Not an OpenSSH public key")
	seeOther(t, h.post("/security/ssh-keys", url.Values{"name": {"laptop"}, "public_key": {line}}), "/security/ssh?notice=ssh-key-added#ssh-keys")
	expect(t, h.post("/security/ssh-keys", url.Values{"name": {"other"}, "public_key": {line}}), http.StatusConflict, "already registered")
	// A key for an agent acts as an agent token, which the form offers.
	if _, _, err := h.st.CreateToken(store.Token{Name: "bot", Kind: store.TokenAgent, Tools: store.Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	botPub, _, _ := ed25519.GenerateKey(rand.Reader)
	botPK, _ := ssh.NewPublicKey(botPub)
	botLine := string(ssh.MarshalAuthorizedKey(botPK))
	expect(t, h.post("/security/ssh-keys", url.Values{"name": {"bot-key"}, "public_key": {botLine}, "token": {"gone"}}), http.StatusUnprocessableEntity, "no longer exists")
	seeOther(t, h.post("/security/ssh-keys", url.Values{"name": {"bot-key"}, "public_key": {botLine}, "token": {"bot"}}), "/security/ssh?notice=ssh-key-added#ssh-keys")
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, `<option value="bot">`, `href="/tokens/bot"`)
	if k, err := h.st.FindSSHKey(botPK); err != nil || k.Token != "bot" {
		t.Fatalf("bound key = %+v %v", k, err)
	}
	seeOther(t, h.post("/security/ssh-keys/delete", url.Values{"name": {"bot-key"}}), "/security/ssh?notice=ssh-key-removed#ssh-keys")
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, esc(ssh.FingerprintSHA256(pk)), "me@laptop")
	if !h.audited("msg=sshkey_create", "subject=bot-key") {
		t.Error("not audited")
	}

	// Adding needs a fresh sign-in; removing does not.
	h.stale()
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	pk2, _ := ssh.NewPublicKey(pub2)
	reauthRedirect(t, h.post("/security/ssh-keys", url.Values{"name": {"desk"}, "public_key": {string(ssh.MarshalAuthorizedKey(pk2))}}))
	seeOther(t, h.post("/security/ssh-keys/delete", url.Values{"name": {"laptop"}}), "/security/ssh?notice=ssh-key-removed#ssh-keys")
	if keys, _ := h.st.ListSSHKeys(); len(keys) != 0 {
		t.Fatalf("keys = %+v", keys)
	}
	expect(t, h.post("/security/ssh-keys/delete", url.Values{"name": {"laptop"}}), http.StatusNotFound, "no longer registered")
}

func TestSSHCertsSection(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	if w := h.do(req{method: "GET", path: "/security/ssh"}); strings.Contains(w.Body.String(), `id="ssh-certs"`) {
		t.Fatal("ssh certificates shown with the endpoint off")
	}

	h = setup(t, func(c *Config) {
		c.Owner.SSHEndpoint = &wire.SSHEndpointInfo{Listen: "0.0.0.0:2222", Fingerprint: "SHA256:hostkeyfp", CertsOnly: true}
	})
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/security/ssh"}), 200, `id="ssh-certs"`, "No certificates have been issued",
		"The first certificate makes", "off in the configuration", "certificates only")

	_, k, err := vault.Init(vault.ParseSecret([]byte(vault.GenerateKey())))
	if err != nil {
		t.Fatal(err)
	}
	_, ca, err := h.st.SSHCASigner(k)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(ttl time.Duration) store.SSHCert {
		c, err := h.st.IssueSSHCert(store.SSHCert{Fingerprint: "SHA256:mykeyfp", Connections: []string{"web-1", "web-2"},
			Expires: time.Now().Add(ttl)}, func(uint64) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	live, short := issue(48*time.Hour), issue(time.Second)
	_ = short
	// The page's clock is fixed in December 2026; both are valid by it.
	page := h.do(req{method: "GET", path: "/security/ssh"})
	expect(t, page, 200, esc(ca.Fingerprint), "SHA256:mykeyfp", "<code>web-1</code>, <code>web-2</code>",
		`commandfor="revoke-cert-`+strconv.FormatUint(live.Serial, 10)+`"`)
	checkNoInline(t, "security with certificates", page.Body.String())

	// Revoking only takes access away: no fresh sign-in.
	h.stale()
	serial := strconv.FormatUint(live.Serial, 10)
	expect(t, h.do(req{method: "POST", path: "/security/ssh-certs/revoke", form: url.Values{"serial": {serial}, "csrf": {"nope"}}}), http.StatusForbidden)
	seeOther(t, h.post("/security/ssh-certs/revoke", url.Values{"serial": {serial}}), "/security/ssh?notice=ssh-cert-revoked#ssh-certs")
	if c, _ := h.st.GetSSHCert(live.Serial); c.Revoked.IsZero() {
		t.Fatal("not revoked")
	}
	page = h.do(req{method: "GET", path: "/security/ssh?notice=ssh-cert-revoked"})
	expect(t, page, 200, "Certificate revoked.", `<span class="state">revoked</span>`)
	if strings.Contains(page.Body.String(), `commandfor="revoke-cert-`+serial+`"`) {
		t.Fatal("a revoked certificate still offers Revoke")
	}
	expect(t, h.post("/security/ssh-certs/revoke", url.Values{"serial": {"999"}}), http.StatusNotFound, "no such certificate")
	expect(t, h.post("/security/ssh-certs/revoke", url.Values{"serial": {"x"}}), http.StatusNotFound, "no such certificate")
	if !h.audited("msg=sshcert_revoke") {
		t.Error("not audited")
	}
}
