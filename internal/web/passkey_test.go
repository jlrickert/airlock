package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// authenticator is a software passkey: ES256, "none" attestation, user
// verification always done. It answers the options the gateway sends as a
// browser's toJSON() would.
type authenticator struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	id     []byte
	user   []byte
	count  uint32
	aaguid []byte
}

func newAuthenticator(t *testing.T) *authenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	aaguid, _ := hex.DecodeString("bada5566a7aa401fbd9645619a55120d") // 1Password
	return &authenticator{t: t, key: key, id: id, aaguid: aaguid}
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

func (a *authenticator) authData(rpID string, flags byte, attested []byte) []byte {
	rp := sha256.Sum256([]byte(rpID))
	out := append(rp[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.count)
	return append(out, attested...)
}

func clientData(typ, challenge string) []byte {
	data, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": testOrigin, "crossOrigin": false})
	return data
}

// options decodes the JSON options the gateway sent.
func options(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	expect(t, w, http.StatusOK)
	var o map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &o); err != nil {
		t.Fatalf("options: %v: %s", err, w.Body)
	}
	return o
}

// create answers creation options with a new credential.
func (a *authenticator) create(o map[string]any) map[string]any {
	a.t.Helper()
	user, _ := o["user"].(map[string]any)
	rp, _ := o["rp"].(map[string]any)
	var err error
	if a.user, err = b64.DecodeString(user["id"].(string)); err != nil {
		a.t.Fatal(err)
	}
	x, y := make([]byte, 32), make([]byte, 32)
	a.key.X.FillBytes(x)
	a.key.Y.FillBytes(y)
	cose, err := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	if err != nil {
		a.t.Fatal(err)
	}
	attested := append(append([]byte{}, a.aaguid...), byte(len(a.id)>>8), byte(len(a.id)))
	attested = append(append(attested, a.id...), cose...)
	att, err := cbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{},
		"authData": a.authData(rp["id"].(string), flagUP|flagUV|flagAT, attested),
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(clientData("webauthn.create", o["challenge"].(string))),
			"attestationObject": b64.EncodeToString(att),
			"transports":        []string{"internal"},
		},
	}
}

// get answers request options with an assertion.
func (a *authenticator) get(o map[string]any) map[string]any {
	a.t.Helper()
	return a.getWith(o, flagUP|flagUV)
}

// getWith answers with the given flags, e.g. without user verification.
func (a *authenticator) getWith(o map[string]any, flags byte) map[string]any {
	a.t.Helper()
	auth := a.authData(o["rpId"].(string), flags, nil)
	cd := clientData("webauthn.get", o["challenge"].(string))
	sum := sha256.Sum256(cd)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, sha256Sum(append(append([]byte{}, auth...), sum[:]...)))
	if err != nil {
		a.t.Fatal(err)
	}
	return map[string]any{
		"id": b64.EncodeToString(a.id), "rawId": b64.EncodeToString(a.id), "type": "public-key",
		"authenticatorAttachment": "platform", "clientExtensionResults": map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    b64.EncodeToString(cd),
			"authenticatorData": b64.EncodeToString(auth),
			"signature":         b64.EncodeToString(sig),
			"userHandle":        b64.EncodeToString(a.user),
		},
	}
}

func sha256Sum(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

// api posts JSON as passkey.js does, with the session's CSRF header.
func (h *harness) api(path string, body any) *httptest.ResponseRecorder {
	h.t.Helper()
	header := map[string]string{"Accept": "application/json", "Referer": testOrigin + "/security"}
	if h.cookie != nil {
		header["X-CSRF-Token"] = h.session().CSRF
	}
	if body == nil {
		body = struct{}{}
	}
	return h.do(req{method: "POST", path: path, json: body, header: header})
}

// register adds a passkey through the security page's endpoints.
func (h *harness) register(a *authenticator) {
	h.t.Helper()
	o := options(h.t, h.api("/security/passkeys/options", nil))
	expect(h.t, h.api("/security/passkeys", a.create(o)), http.StatusOK, `"redirect":"/security?notice=passkey-added"`)
}

// passkeySignIn signs in with a and returns the reply.
func (h *harness) passkeySignIn(a *authenticator) *httptest.ResponseRecorder {
	h.t.Helper()
	o := options(h.t, h.api("/login/passkey/options", nil))
	return h.api("/login/passkey", a.get(o))
}

func reply(t *testing.T, w *httptest.ResponseRecorder) map[string]string {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatalf("reply: %v: %s", err, w.Body)
	}
	return m
}

func TestPasskeyRegisterAndSignIn(t *testing.T) {
	h := setup(t, nil)
	expect(t, h.api("/login/passkey/options", nil), http.StatusNotFound, "No passkey")
	if strings.Contains(h.do(req{method: "GET", path: "/login"}).Body.String(), "data-passkey-login") {
		t.Fatal("login offers a passkey before one exists")
	}
	h.login(testPassword)
	a := newAuthenticator(t)
	o := options(t, h.api("/security/passkeys/options", nil))
	sel, _ := o["authenticatorSelection"].(map[string]any)
	if sel["residentKey"] != "required" || sel["userVerification"] != "required" || o["attestation"] != "none" {
		t.Fatalf("creation options: %v", o)
	}
	if rp, _ := o["rp"].(map[string]any); rp["id"] != "localhost" {
		t.Fatalf("rp: %v", o["rp"])
	}
	expect(t, h.api("/security/passkeys", a.create(o)), http.StatusOK, "passkey-added")
	// The same answer again: its challenge is spent.
	expect(t, h.api("/security/passkeys", a.create(o)), http.StatusBadRequest, "expired")

	keys, err := h.st.ListPasskeys()
	if err != nil || len(keys) != 1 || keys[0].Name != "1Password" || keys[0].ID != b64.EncodeToString(a.id) {
		t.Fatalf("passkeys: %v %v", keys, err)
	}
	owner, _ := h.st.GetOwner()
	if string(owner.PasskeyUserID) != string(a.user) || len(a.user) != 32 {
		t.Fatal("the user handle is not the owner's")
	}
	// A second registration excludes the first passkey.
	o = options(t, h.api("/security/passkeys/options", nil))
	ex, _ := o["excludeCredentials"].([]any)
	if len(ex) != 1 || ex[0].(map[string]any)["id"] != keys[0].ID {
		t.Fatalf("excludeCredentials: %v", o["excludeCredentials"])
	}
	page := h.do(req{method: "GET", path: "/security"}).Body.String()
	for _, want := range []string{"1Password", `data-passkey-rp-id="localhost"`, `data-passkey-credential-ids="` + keys[0].ID + `"`, `data-passkey-user-id="` + b64.EncodeToString(a.user) + `"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("security page lacks %q", want)
		}
	}
	checkNoInline(t, "security with passkeys", page)

	h.post("/logout", url.Values{})
	login := h.do(req{method: "GET", path: "/login"}).Body.String()
	if !strings.Contains(login, "data-passkey-login") || !strings.Contains(login, `autocomplete="current-password webauthn"`) {
		t.Fatalf("login page:\n%s", login)
	}
	checkNoInline(t, "login with passkeys", login)

	h.clock.add(time.Minute)
	a.count = 1
	w := h.passkeySignIn(a)
	expect(t, w, http.StatusOK)
	if reply(t, w)["redirect"] != "/" || h.cookie == nil {
		t.Fatalf("sign-in: %s", w.Body)
	}
	ws := h.session()
	if ws.Method != "passkey" || !h.srv.fresh(ws) {
		t.Fatalf("session: %+v", ws)
	}
	expect(t, h.do(req{method: "GET", path: "/"}), http.StatusOK)
	keys, _ = h.st.ListPasskeys()
	var c webauthn.Credential
	if err := json.Unmarshal(keys[0].Credential, &c); err != nil || c.Authenticator.SignCount != 1 || !keys[0].LastUsed.Equal(h.clock.now()) {
		t.Fatalf("use not recorded: %+v %v %v", c.Authenticator, keys[0].LastUsed, err)
	}
	if !strings.Contains(h.audit.String(), "method=passkey") {
		t.Fatalf("audit: %s", h.audit)
	}
}

func TestPasskeyTwoPrompts(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	a := newAuthenticator(t)
	h.register(a)
	h.post("/logout", url.Values{})
	// The button asks before autofill's options arrive: the later ask must
	// not spoil the earlier one, and each answer works once.
	button := options(t, h.api("/login/passkey/options", nil))
	options(t, h.api("/login/passkey/options", nil))
	a.count = 1
	answer := a.get(button)
	expect(t, h.api("/login/passkey", answer), http.StatusOK)
	h.cookie = nil
	expect(t, h.api("/login/passkey", answer), http.StatusBadRequest, "expired")
	// Without the browser's cookie, no challenge is found.
	h.cookie = nil
	o := options(t, h.api("/login/passkey/options", nil))
	clear(h.jar)
	a.count = 3
	expect(t, h.api("/login/passkey", a.get(o)), http.StatusBadRequest, "expired")
}

func TestPasskeyRefused(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	a := newAuthenticator(t)
	h.register(a)
	h.post("/logout", url.Values{})

	// A passkey the gateway does not know: 404, so the page can tell the
	// password manager to forget it.
	stranger := newAuthenticator(t)
	stranger.user = a.user
	w := h.passkeySignIn(stranger)
	expect(t, w, http.StatusNotFound, "not registered")
	if h.cookie != nil {
		t.Fatal("signed in with an unknown passkey")
	}

	// The right credential ID with the wrong key.
	forged := newAuthenticator(t)
	forged.id, forged.user = a.id, a.user
	expect(t, h.passkeySignIn(forged), http.StatusUnauthorized, "not accepted")

	// The right key under another user handle.
	other := *a
	other.user = []byte("someone else")
	expect(t, h.passkeySignIn(&other), http.StatusUnauthorized)

	// A sign count that goes backwards suggests a cloned key.
	a.count = 5
	expect(t, h.passkeySignIn(a), http.StatusOK)
	h.cookie = nil
	a.count = 3
	expect(t, h.passkeySignIn(a), http.StatusUnauthorized)
	if h.cookie != nil || !strings.Contains(h.audit.String(), "cloned") {
		t.Fatalf("clone not refused: %s", h.audit)
	}

	// Failures count toward the limiter; the sign-in above reset it.
	for range passwd.MaxFailures - 1 {
		h.passkeySignIn(forged)
	}
	expect(t, h.passkeySignIn(a), http.StatusTooManyRequests)
}

func TestPasskeyReauth(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	a := newAuthenticator(t)
	h.register(a)
	h.clock.add(ReauthWindow + time.Second)

	// A stale session is sent to /reauth, as JSON for passkey.js.
	w := h.api("/security/passkeys/options", nil)
	expect(t, w, http.StatusForbidden)
	if reply(t, w)["reauth"] != "/reauth?next=%2Fsecurity" {
		t.Fatalf("reauth reply: %s", w.Body)
	}
	page := h.do(req{method: "GET", path: "/reauth?next=%2Fsecurity"}).Body.String()
	if !strings.Contains(page, `data-passkey-reauth data-passkey-next="/security"`) || !strings.Contains(page, "Confirm with the password") {
		t.Fatalf("reauth page:\n%s", page)
	}
	checkNoInline(t, "reauth with passkeys", page)

	o := options(t, h.api("/reauth/passkey/options", nil))
	allow, _ := o["allowCredentials"].([]any)
	if len(allow) != 1 || allow[0].(map[string]any)["id"] != b64.EncodeToString(a.id) {
		t.Fatalf("allowCredentials: %v", o["allowCredentials"])
	}
	a.count = 1
	w = h.api("/reauth/passkey?next="+url.QueryEscape("//evil.example.com/"), a.get(o))
	expect(t, w, http.StatusOK)
	if reply(t, w)["redirect"] != "/" || !h.srv.fresh(h.session()) {
		t.Fatalf("reauth: %s", w.Body)
	}

	// Only the owner's passkeys confirm.
	h.clock.add(ReauthWindow + time.Second)
	stranger := newAuthenticator(t)
	stranger.user = a.user
	o = options(t, h.api("/reauth/passkey/options", nil))
	expect(t, h.api("/reauth/passkey", stranger.get(o)), http.StatusNotFound)
	if h.srv.fresh(h.session()) {
		t.Fatal("fresh after a refused passkey")
	}
}

func TestPasswordLoginSwitch(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	expect(t, h.post("/security/password-login", url.Values{}), http.StatusConflict, "Add a passkey")
	a := newAuthenticator(t)
	h.register(a)
	w := h.post("/security/password-login", url.Values{})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/security?notice=password-off" {
		t.Fatalf("turn off: %d %s", w.Code, w.Body)
	}
	page := h.do(req{method: "GET", path: "/security"}).Body.String()
	if strings.Contains(page, `id="password"`) || strings.Contains(page, `id="totp"`) || !strings.Contains(page, "Turn password sign-in on") {
		t.Fatalf("security page with password sign-in off:\n%s", page)
	}
	reauth := h.do(req{method: "GET", path: "/reauth"}).Body.String()
	if strings.Contains(reauth, `action="/reauth"`) {
		t.Fatal("reauth offers the password while it is off")
	}
	// The last passkey stays while it is the only way in.
	expect(t, h.post("/security/passkeys/delete", url.Values{"id": {b64.EncodeToString(a.id)}}), http.StatusConflict, "last passkey")

	h.post("/logout", url.Values{})
	expect(t, h.do(req{method: "GET", path: "/login"}), http.StatusOK, "Password sign-in is turned off", "data-passkey-login")
	expect(t, h.login(testPassword), http.StatusForbidden)
	if h.cookie != nil {
		t.Fatal("password signed in while off")
	}
	a.count = 1
	expect(t, h.passkeySignIn(a), http.StatusOK)

	w = h.post("/security/password-login", url.Values{"enabled": {"on"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/security?notice=password-on" {
		t.Fatalf("turn on: %d %s", w.Code, w.Body)
	}
	w = h.post("/security/passkeys/delete", url.Values{"id": {b64.EncodeToString(a.id)}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	if n, _ := h.st.CountPasskeys(); n != 0 {
		t.Fatalf("%d passkeys left", n)
	}
	expect(t, h.post("/security/passkeys/delete", url.Values{"id": {"nope"}}), http.StatusNotFound)
}

func TestPasskeyRename(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	a := newAuthenticator(t)
	h.register(a)
	id := b64.EncodeToString(a.id)
	w := h.post("/security/passkeys/rename", url.Values{"id": {id}, "name": {"  Laptop  "}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("rename: %d %s", w.Code, w.Body)
	}
	if keys, _ := h.st.ListPasskeys(); keys[0].Name != "Laptop" {
		t.Fatalf("name %q", keys[0].Name)
	}
	expect(t, h.post("/security/passkeys/rename", url.Values{"id": {id}, "name": {" "}}), http.StatusUnprocessableEntity)
	expect(t, h.post("/security/passkeys/rename", url.Values{"id": {"nope"}, "name": {"x"}}), http.StatusNotFound)
	// Changes need the CSRF token.
	w = h.do(req{method: "POST", path: "/security/passkeys/options", json: struct{}{}, header: map[string]string{"Accept": "application/json"}})
	if w.Code == http.StatusOK {
		t.Fatal("registration options without the CSRF token")
	}
}

func TestProviderName(t *testing.T) {
	for _, c := range []struct {
		aaguid, want string
	}{
		{"ea9b8d664d011d213ce4b6b48cb575d4", "Google Password Manager"},
		{"fbfc3007154e4ecc8c0b6e020557d7bd", "Apple Passwords"},
		{"00000000000000000000000000000000", "Passkey"},
		{"", "Passkey"},
	} {
		b, _ := hex.DecodeString(c.aaguid)
		if got := providerName(b); got != c.want {
			t.Errorf("%s: %q, want %q", c.aaguid, got, c.want)
		}
	}
}

// The store refuses what the handlers rely on it to refuse.
func TestPasskeyStoreRules(t *testing.T) {
	h := setup(t, nil)
	if _, err := h.st.UpdateOwner(func(o *store.Owner) error { o.PasswordLogin = false; return nil }); err == nil {
		t.Fatal("password login off with no passkey")
	}
}

// Anyone may ask for a sign-in prompt, but only so often per address.
func TestPasskeyPromptLimit(t *testing.T) {
	h := setup(t, nil)
	for range maxPasskeyAsks {
		if w := h.do(req{method: "POST", path: "/login/passkey/options", remote: "[2001:db8::1:1]:1"}); w.Code == http.StatusTooManyRequests {
			t.Fatal("limited early")
		}
	}
	// The same /64 is the same asker.
	expect(t, h.do(req{method: "POST", path: "/login/passkey/options", remote: "[2001:db8::2:2]:1"}), http.StatusTooManyRequests)
	if w := h.do(req{method: "POST", path: "/login/passkey/options", remote: "192.0.2.50:1"}); w.Code == http.StatusTooManyRequests {
		t.Fatal("another address limited")
	}
}
