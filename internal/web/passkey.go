package web

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jlrickert/airlock/internal/store"
)

const (
	// maxPasskeyAsks passkey sign-in prompts per address per window.
	maxPasskeyAsks = 60
	// maxLoginPrompts bounds the passkey sign-in prompts held at once.
	maxLoginPrompts = 1024
)

// ceremonyTimeout is how long a passkey prompt may take.
const ceremonyTimeout = 5 * time.Minute

// webauthnCookie binds a passkey sign-in's challenge to the browser that
// asked for it.
const webauthnCookie = "airlock-webauthn"

var b64 = base64.RawURLEncoding

// newWebAuthn configures the relying party from base_url: its host is the
// RP ID and its origin the only one accepted. Passkeys are discoverable and
// always verify the user (PIN or biometrics), so a passkey sign-in is a full
// one.
func newWebAuthn(origin string) (*webauthn.WebAuthn, error) {
	u, err := url.Parse(origin)
	if err != nil {
		return nil, err
	}
	timeout := webauthn.TimeoutConfig{Enforce: true, Timeout: ceremonyTimeout, TimeoutUVD: ceremonyTimeout}
	return webauthn.New(&webauthn.Config{
		RPID:                  u.Hostname(),
		RPDisplayName:         "airlock",
		RPOrigins:             []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
}

// ownerUser is the owner as WebAuthn sees them.
type ownerUser struct {
	id    []byte
	creds []webauthn.Credential
	keys  []store.Passkey
}

func (u *ownerUser) WebAuthnID() []byte                         { return u.id }
func (u *ownerUser) WebAuthnName() string                       { return "owner" }
func (u *ownerUser) WebAuthnDisplayName() string                { return "airlock owner" }
func (u *ownerUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// passkey returns the stored passkey with a raw credential ID.
func (u *ownerUser) passkey(rawID []byte) (store.Passkey, bool) {
	id := b64.EncodeToString(rawID)
	for _, k := range u.keys {
		if k.ID == id {
			return k, true
		}
	}
	return store.Passkey{}, false
}

// loadOwner reads the owner's user handle, creating it when create is set,
// and their passkeys.
func (s *Server) loadOwner(create bool) (*ownerUser, error) {
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return nil, err
	}
	if len(o.PasskeyUserID) == 0 && create {
		id := make([]byte, 32)
		_, _ = rand.Read(id)
		if o, err = s.cfg.Owner.Store.UpdateOwner(func(x *store.Owner) error {
			if len(x.PasskeyUserID) == 0 {
				x.PasskeyUserID = id
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	keys, err := s.cfg.Owner.Store.ListPasskeys()
	if err != nil {
		return nil, err
	}
	u := &ownerUser{id: o.PasskeyUserID, keys: keys}
	for _, k := range keys {
		var c webauthn.Credential
		if err := json.Unmarshal(k.Credential, &c); err != nil {
			return nil, fmt.Errorf("passkey %s: %w", k.Name, err)
		}
		u.creds = append(u.creds, c)
	}
	return u, nil
}

// recordUse stores a credential's new sign count and flags after a sign-in.
func (s *Server) recordUse(id string, c *webauthn.Credential) {
	data, err := json.Marshal(c)
	if err == nil {
		now := s.cfg.Now()
		err = s.cfg.Owner.Store.UpdatePasskey(id, func(p *store.Passkey) error {
			p.Credential, p.LastUsed = data, now
			return nil
		})
	}
	if err != nil {
		s.cfg.Log.Warn("web: recording passkey use failed", "err", err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// jsonError answers a passkey request; the page shows msg.
func jsonError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) hold(h *holder[*webauthn.SessionData], key string, sd *webauthn.SessionData) {
	now := s.cfg.Now()
	h.put(key, sd, now.Add(ceremonyTimeout), now)
}

// take returns a challenge once: it is never answered twice.
func (s *Server) take(h *holder[*webauthn.SessionData], key string) (*webauthn.SessionData, bool) {
	sd, ok := h.get(key, s.cfg.Now())
	h.del(key)
	return sd, ok
}

func (s *Server) passkeyLoginOptions(w http.ResponseWriter, r *http.Request) {
	// Anyone may ask for a prompt: each address gets a few, so a flood
	// cannot push the owner's prompt out of the holder.
	addr := addrFrom(r.Context())
	if !s.asks.Allow(addr) {
		jsonError(w, http.StatusTooManyRequests, errThrottled.msg)
		return
	}
	s.asks.Fail(addr)
	u, err := s.loadOwner(false)
	if err != nil {
		s.cfg.Log.Error("web: passkey options", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	if len(u.creds) == 0 {
		jsonError(w, http.StatusNotFound, "No passkey is registered for this gateway.")
		return
	}
	assertion, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.cfg.Log.Error("web: passkey options", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	// The cookie ties the challenge to this browser. A page may ask twice,
	// for autofill and for the button, so the browser keeps one cookie and
	// each challenge is held under it.
	token := ""
	if c, err := r.Cookie(s.cookieName(webauthnCookie)); err == nil && len(c.Value) == 43 {
		token = c.Value
	} else {
		token = randomToken()
	}
	s.hold(&s.logins, loginKey(token, sd.Challenge), sd)
	http.SetCookie(w, s.newCookie(webauthnCookie, token, ceremonyTimeout))
	writeJSON(w, http.StatusOK, assertion.Response)
}

func loginKey(token, challenge string) string {
	return sessionID(token) + ":" + challenge
}

var errNotOwner = errors.New("passkey is not the owner's")

func (s *Server) passkeyLogin(w http.ResponseWriter, r *http.Request) {
	addr := addrFrom(r.Context())
	if !s.limiter.Allow(addr) {
		jsonError(w, http.StatusTooManyRequests, errThrottled.msg)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "The browser's answer could not be read.")
		return
	}
	c, err := r.Cookie(s.cookieName(webauthnCookie))
	if err != nil {
		jsonError(w, http.StatusBadRequest, "The passkey prompt expired. Try again.")
		return
	}
	sd, ok := s.take(&s.logins, loginKey(c.Value, parsed.Response.CollectedClientData.Challenge))
	if !ok {
		jsonError(w, http.StatusBadRequest, "The passkey prompt expired. Try again.")
		return
	}
	u, err := s.loadOwner(false)
	if err != nil {
		s.cfg.Log.Error("web: passkey sign-in", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	pk, known := u.passkey(parsed.RawID)
	if !known {
		s.authFailed(addr, "passkey", errUnknownKey)
		// 404 lets the page tell the password manager to forget it.
		jsonError(w, http.StatusNotFound, "This passkey is not registered with this gateway.")
		return
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		if len(u.id) == 0 || !bytes.Equal(userHandle, u.id) {
			return nil, errNotOwner
		}
		return u, nil
	}, *sd, parsed)
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("sign count went backwards: the passkey may be cloned")
	}
	if err != nil {
		s.limiter.Fail(addr)
		s.authFailed(addr, "passkey", err, "passkey", pk.Name)
		jsonError(w, http.StatusUnauthorized, "The passkey was not accepted.")
		return
	}
	s.recordUse(pk.ID, cred)
	s.limiter.Reset(addr)
	http.SetCookie(w, s.newCookie(webauthnCookie, "", -1))
	if err := s.openSession(w, r, "passkey"); err != nil {
		s.cfg.Log.Error("web: passkey sign-in", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	s.record(r, SignIn, "", "", nil, "method", "passkey", "passkey", pk.Name)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/"})
}

func (s *Server) passkeyRegisterOptions(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	u, err := s.loadOwner(true)
	if err != nil {
		s.cfg.Log.Error("web: passkey registration", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	creation, sd, err := s.wa.BeginRegistration(u,
		webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()))
	if err != nil {
		s.cfg.Log.Error("web: passkey registration", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	s.hold(&s.ceremonies, "register:"+ws.ID, sd)
	writeJSON(w, http.StatusOK, creation.Response)
}

func (s *Server) passkeyRegister(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	sd, ok := s.take(&s.ceremonies, "register:"+ws.ID)
	if !ok {
		jsonError(w, http.StatusBadRequest, "The passkey prompt expired. Try again.")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(r.Body)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "The browser's answer could not be read.")
		return
	}
	u, err := s.loadOwner(true)
	if err != nil {
		s.cfg.Log.Error("web: passkey registration", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	cred, err := s.wa.CreateCredential(u, *sd, parsed)
	if err != nil {
		s.cfg.Log.Warn("web: passkey not registered", "err", err)
		jsonError(w, http.StatusBadRequest, "The passkey was not accepted.")
		return
	}
	data, err := json.Marshal(cred)
	if err == nil {
		err = s.cfg.Owner.Store.AddPasskey(store.Passkey{
			ID: b64.EncodeToString(cred.ID), Name: providerName(cred.Authenticator.AAGUID), Credential: data,
		})
	}
	if err != nil {
		s.cfg.Log.Error("web: storing passkey", "err", err)
		jsonError(w, http.StatusInternalServerError, "The passkey could not be stored.")
		return
	}
	s.record(r, PasskeyAdd, "", "", nil)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": noticeURL("/security", "passkey-added")})
}

func (s *Server) passkeyReauthOptions(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	u, err := s.loadOwner(false)
	if err != nil || len(u.creds) == 0 {
		jsonError(w, http.StatusNotFound, "No passkey is registered for this gateway.")
		return
	}
	// Only the owner's own passkeys are offered.
	assertion, sd, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.cfg.Log.Error("web: passkey reauth", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	s.hold(&s.ceremonies, "reauth:"+ws.ID, sd)
	writeJSON(w, http.StatusOK, assertion.Response)
}

func (s *Server) passkeyReauth(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	addr := addrFrom(r.Context())
	if !s.limiter.Allow(addr) {
		jsonError(w, http.StatusTooManyRequests, errThrottled.msg)
		return
	}
	sd, ok := s.take(&s.ceremonies, "reauth:"+ws.ID)
	if !ok {
		jsonError(w, http.StatusBadRequest, "The passkey prompt expired. Try again.")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		jsonError(w, http.StatusBadRequest, "The browser's answer could not be read.")
		return
	}
	u, err := s.loadOwner(false)
	if err != nil {
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	pk, known := u.passkey(parsed.RawID)
	if !known {
		jsonError(w, http.StatusNotFound, "This passkey is not registered with this gateway.")
		return
	}
	cred, err := s.wa.ValidateLogin(u, *sd, parsed)
	if err == nil && cred.Authenticator.CloneWarning {
		err = errors.New("sign count went backwards: the passkey may be cloned")
	}
	if err != nil {
		s.limiter.Fail(addr)
		s.authFailed(addr, "passkey", err, "passkey", pk.Name)
		jsonError(w, http.StatusUnauthorized, "The passkey was not accepted.")
		return
	}
	s.recordUse(pk.ID, cred)
	s.markFresh(r)
	s.limiter.Reset(addr)
	s.record(r, Reauth, "", "", nil, "method", "passkey")
	writeJSON(w, http.StatusOK, map[string]string{"redirect": safeNext(r.URL.Query().Get("next"))})
}

func (s *Server) renamePasskey(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	err := s.cfg.Owner.Store.UpdatePasskey(r.PostFormValue("id"), func(p *store.Passkey) error {
		p.Name = name
		return nil
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.refuseSecurity(w, r, http.StatusNotFound, "That passkey no longer exists.")
	case err != nil:
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "A passkey name is 1 to 64 characters.")
	default:
		s.record(r, PasskeyRename, "", "", nil, "name", name)
		redirectNotice(w, r, "/security", "passkey-renamed")
	}
}

func (s *Server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	err := s.cfg.Owner.Store.DeletePasskey(r.PostFormValue("id"))
	switch {
	case errors.Is(err, store.ErrLastPasskey):
		s.refuseSecurity(w, r, http.StatusConflict, "This is the last passkey and password sign-in is off. Turn password sign-in on first.")
	case errors.Is(err, store.ErrNotFound):
		s.refuseSecurity(w, r, http.StatusNotFound, "That passkey no longer exists.")
	case err != nil:
		s.fail(w, r, err)
	default:
		s.record(r, PasskeyRemove, "", "", nil)
		redirectNotice(w, r, "/security", "passkey-removed")
	}
}

// setPasswordLogin turns password sign-in on or off. Off needs a passkey,
// which the store enforces.
func (s *Server) setPasswordLogin(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("enabled") == "on"
	_, err := s.cfg.Owner.Store.UpdateOwner(func(o *store.Owner) error {
		o.PasswordLogin = on
		return nil
	})
	if errors.Is(err, store.ErrLastPasskey) {
		s.refuseSecurity(w, r, http.StatusConflict, "Add a passkey before turning password sign-in off.")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, PasswordLogin, "", "", nil, "on", on)
	notice := "password-on"
	if !on {
		notice = "password-off"
	}
	redirectNotice(w, r, "/security", notice)
}

// providers names common passkey providers by AAGUID, so a new passkey has
// a useful name until it is renamed. From the passkeydeveloper registry; a
// hint only, never a security decision.
var providers = map[string]string{
	"ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4": "Google Password Manager",
	"fbfc3007-154e-4ecc-8c0b-6e020557d7bd": "Apple Passwords",
	"dd4ec289-e01d-41c9-bb89-70fa845d4bf2": "iCloud Keychain (Managed)",
	"bada5566-a7aa-401f-bd96-45619a55120d": "1Password",
	"d548826e-79b4-db40-a3d8-11116f7e8349": "Bitwarden",
	"adce0002-35bc-c60a-648b-0b25f1f05503": "Chrome on Mac",
	"b5397666-4885-aa6b-cebf-e52262a439a2": "Chromium Browser",
	"08987058-cadc-4b81-b6e1-30de50dcbe96": "Windows Hello",
	"9ddd1817-af5a-4672-a2b9-3e3dd95000a9": "Windows Hello",
	"6028b017-b1d4-4c02-b4b3-afcdafc96bb2": "Windows Hello",
	"531126d6-e717-415c-9320-3d9aa6981239": "Dashlane",
	"53414d53-554e-4700-0000-000000000000": "Samsung Pass",
}

func providerName(aaguid []byte) string {
	if len(aaguid) == 16 {
		id := fmt.Sprintf("%x-%x-%x-%x-%x", aaguid[0:4], aaguid[4:6], aaguid[6:8], aaguid[8:10], aaguid[10:16])
		if n, ok := providers[id]; ok {
			return n
		}
	}
	return "Passkey"
}
