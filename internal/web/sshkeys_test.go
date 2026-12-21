package web

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/store"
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
