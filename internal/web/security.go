package web

import (
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/qr"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/totp"
	"github.com/jlrickert/airlock/internal/wire"
)

// enrolTimeout is how long a new TOTP secret waits to be confirmed.
const enrolTimeout = 10 * time.Minute

// fresh reports whether the session's last full sign-in is recent enough
// for a sensitive change.
func (s *Server) fresh(ws store.WebSession) bool {
	return s.cfg.Now().Sub(ws.ReauthAt) <= ReauthWindow
}

// markFresh records a full sign-in on the request's session.
func (s *Server) markFresh(r *http.Request) {
	ws, ok := sessionFrom(r.Context())
	if !ok {
		return
	}
	now := s.cfg.Now()
	ws.ReauthAt, ws.LastSeen = now, now
	if err := s.cfg.Owner.Store.PutWebSession(ws, now.Add(-IdleTimeout)); err != nil {
		s.cfg.Log.Warn("web: recording re-authentication failed", "err", err)
	}
}

// requireFresh sends a session whose last full sign-in is older than
// ReauthWindow to /reauth, and back to the page it came from afterwards.
func (s *Server) requireFresh(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.freshFor(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// freshFor reports whether the session signed in fully within
// ReauthWindow; if not, it sends it to /reauth (as requireFresh) and
// reports false. For changes that are sensitive only sometimes, such as
// turning shells on.
func (s *Server) freshFor(w http.ResponseWriter, r *http.Request) bool {
	ws, _ := sessionFrom(r.Context())
	if s.fresh(ws) {
		return true
	}
	back := r.URL.RequestURI()
	if r.Method != http.MethodGet {
		back = "/"
		if ref, err := url.Parse(r.Referer()); err == nil && ref.Path != "" {
			back = ref.Path
		}
	}
	to := "/reauth?next=" + url.QueryEscape(safeNext(back))
	switch {
	case strings.Contains(r.Header.Get("Accept"), "application/json"):
		writeJSON(w, http.StatusForbidden, map[string]string{"reauth": to})
	case r.Header.Get("HX-Request") != "":
		w.Header().Set("HX-Redirect", to)
		w.WriteHeader(http.StatusForbidden)
	default:
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
	return false
}

// safeNext keeps a redirect on this site: a path and query, never another
// host. Browsers drop tabs and newlines from URLs and read \ as /, so
// "/\t/evil.example.com" would leave the site; those are refused.
func safeNext(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" ||
		!strings.HasPrefix(u.Path, "/") || strings.ContainsAny(next, "\\\t\r\n") {
		return "/"
	}
	out := (&url.URL{Path: u.Path, RawQuery: u.RawQuery}).String()
	if strings.HasPrefix(out, "//") {
		return "/"
	}
	return out
}

type sessionRow struct {
	store.WebSession
	Current bool
}

type securityData struct {
	// Tab is the open tab: signin, ssh, cli or sessions.
	Tab           string
	Tabs          []tabItem
	TOTP          bool
	PasswordLogin bool
	Passkeys      []store.Passkey
	// RPID, UserID and CredentialIDs let the page tell the browser's
	// password manager which passkeys still exist.
	RPID          string
	UserID        string
	CredentialIDs string
	Sessions      []sessionRow
	// Approvals says the approval setting applies; CLIApproval is whether
	// it is on (it takes effect only while a passkey exists).
	Approvals, CLIApproval bool
	// SSHKeys are the owner's keys for the SSH endpoint, shown when it is
	// on or keys exist.
	SSHKeys []store.SSHKey
	// AgentTokens are the tokens a new key can be bound to.
	AgentTokens []string
	SSHEndpoint *wire.SSHEndpointInfo
	// SSHCerts are the certificates issued for the SSH endpoint, and
	// SSHCA the authority that signs them (nil before the first).
	SSHCerts []certRow
	SSHCA    *store.SSHCA
}

// TokenOptions are the agent tokens a new SSH key can act as.
func (d securityData) TokenOptions() []option {
	out := make([]option, len(d.AgentTokens))
	for i, t := range d.AgentTokens {
		out[i] = option{Value: t, Label: "Agent token " + t}
	}
	return out
}

type certRow struct {
	store.SSHCert
	// State is valid, expired or revoked.
	State string
}

// securityTabs are the Security page's tabs. A POST belongs on the tab
// that holds its form.
var securityTabs = tabSet{Base: "/security", Tabs: []tabDef{
	{"signin", "Sign-in"}, {"ssh", "SSH access"}, {"cli", "CLI"}, {"sessions", "Sessions"},
}, Post: map[string]string{"ssh-keys": "ssh", "ssh-certs": "ssh", "ssh-endpoint": "ssh", "cli-approval": "cli"}}

func (s *Server) securityView(r *http.Request) (view, error) {
	v := s.newView(r, "Security", "/security")
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return v, err
	}
	all, err := s.cfg.Owner.Store.ListWebSessions()
	if err != nil {
		return v, err
	}
	ws, _ := sessionFrom(r.Context())
	now := s.cfg.Now()
	keys, err := s.cfg.Owner.Store.ListPasskeys()
	if err != nil {
		return v, err
	}
	sw, err := s.cfg.Owner.Store.Switches()
	if err != nil {
		return v, err
	}
	d := securityData{
		TOTP: o.TOTP != nil, PasswordLogin: o.PasswordLogin, Passkeys: keys,
		Approvals: s.cfg.Approvals != nil, CLIApproval: sw.CLIApproval,
		RPID: s.wa.Config.RPID, UserID: b64.EncodeToString(o.PasskeyUserID),
	}
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = k.ID
	}
	d.CredentialIDs = strings.Join(ids, " ")
	if d.SSHKeys, err = s.cfg.Owner.Store.ListSSHKeys(); err != nil {
		return v, err
	}
	d.SSHEndpoint = s.cfg.Owner.SSHEndpointNow()
	toks, err := s.cfg.Owner.Store.ListTokens()
	if err != nil {
		return v, err
	}
	for _, t := range toks {
		if t.Kind == store.TokenAgent {
			d.AgentTokens = append(d.AgentTokens, t.Name)
		}
	}
	certs, err := s.cfg.Owner.Store.ListSSHCerts()
	if err != nil {
		return v, err
	}
	for _, c := range certs {
		row := certRow{SSHCert: c, State: "valid"}
		switch {
		case !c.Revoked.IsZero():
			row.State = "revoked"
		case !now.Before(c.Expires):
			row.State = "expired"
		}
		d.SSHCerts = append(d.SSHCerts, row)
	}
	if ca, err := s.cfg.Owner.Store.GetSSHCA(); err == nil {
		d.SSHCA = &ca
	}
	for _, x := range all {
		if now.Sub(x.LastSeen) > IdleTimeout || now.Sub(x.Created) > MaxAge {
			continue
		}
		d.Sessions = append(d.Sessions, sessionRow{x, x.ID == ws.ID})
	}
	d.Tab = securityTabs.of(r)
	if !d.Approvals && d.Tab == "cli" {
		d.Tab = "signin"
	}
	d.Tabs = securityTabs.items("", d.Tab, func(key string, t *tabItem) bool {
		switch key {
		case "signin":
			t.Count = len(d.Passkeys)
		case "ssh":
			t.Count = len(d.SSHKeys)
			if d.SSHEndpoint != nil && d.SSHEndpoint.Off {
				t.State = "off"
			}
		case "cli":
			return d.Approvals
		case "sessions":
			t.Count = len(d.Sessions)
		}
		return true
	})
	v.Data = d
	return v, nil
}

func (s *Server) securityPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.securityView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "security", v, http.StatusOK)
}

// refuseSecurity shows the security page again with a message.
func (s *Server) refuseSecurity(w http.ResponseWriter, r *http.Request, status int, msg string) {
	v, err := s.securityView(r)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v.Error = msg
	s.render(w, "security", v, status)
}

// refuseFactor shows err's message on the security page, or fails.
func (s *Server) refuseFactor(w http.ResponseWriter, r *http.Request, err error) {
	if status, msg, ok := factorMessage(err); ok {
		s.refuseSecurity(w, r, status, msg)
		return
	}
	s.fail(w, r, err)
}

var errChanged = errors.New("the owner changed during the update")

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	newPassword := r.PostFormValue("new_password")
	if newPassword != r.PostFormValue("confirm_password") {
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "The new passwords do not match.")
		return
	}
	if err := passwd.Check(newPassword); err != nil {
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "The new password "+strings.TrimPrefix(err.Error(), "password ")+".")
		return
	}
	o, secret, err := s.checkFactors(r)
	if err != nil {
		s.refuseFactor(w, r, err)
		return
	}
	hash, err := runSlow(r.Context(), func() string {
		h, _ := passwd.Hash(newPassword, passwd.Default)
		return h
	})
	if err != nil || hash == "" {
		s.refuseFactor(w, r, errBusy)
		return
	}
	var sealed *passwd.Sealed
	if secret != nil {
		if sealed, err = sealTOTP(r.Context(), newPassword, secret); err != nil {
			s.refuseFactor(w, r, err)
			return
		}
	}
	if _, err := s.cfg.Owner.Store.UpdateOwner(func(x *store.Owner) error {
		if x.PasswordHash != o.PasswordHash {
			return errChanged
		}
		x.PasswordHash = hash
		if secret != nil {
			x.TOTP = sealed
		}
		return nil
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	ws, _ := sessionFrom(r.Context())
	if err := s.cfg.Owner.Store.DeleteWebSessions(ws.ID); err != nil {
		s.cfg.Log.Warn("web: ending other sessions failed", "err", err)
	}
	s.markFresh(r)
	s.limiter.Reset(addrFrom(r.Context()))
	s.record(r, PasswordSet, "", "", nil)
	redirectNotice(w, r, securityTabs.url("", "signin"), "password")
}

type totpData struct {
	Secret string
	// URI opens an authenticator app on the same device. html/template
	// refuses otpauth: links unless told the URL is safe; this one is built
	// here from the secret and base_url.
	URI template.URL
	QR  template.HTML
}

// totpView shows a pending secret for enrolment.
func (s *Server) totpView(r *http.Request, secret []byte) (view, error) {
	v := s.newView(r, "Set up TOTP", "/security")
	// The account is owner@host: apps show it under the issuer, and a port
	// would put a second colon in the label.
	host := s.origin
	if u, err := url.Parse(s.origin); err == nil {
		host = u.Hostname()
	}
	uri := totp.URI(secret, "airlock", "owner@"+host)
	code, err := qr.Encode([]byte(uri))
	if err != nil {
		return v, err
	}
	enc := totp.Encode(secret)
	var groups []string
	for len(enc) > 4 {
		groups, enc = append(groups, enc[:4]), enc[4:]
	}
	groups = append(groups, enc)
	// The SVG is built here from the module matrix, with no input in it
	// but its fixed label.
	v.Data = totpData{Secret: strings.Join(groups, " "), URI: template.URL(uri), // #nosec G203 -- built here, not input
		QR: template.HTML(code.SVG(5, "QR code of the TOTP secret")), // #nosec G203 -- generated markup, no input
	}
	return v, nil
}

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request) {
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if o.TOTP != nil {
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	ws, _ := sessionFrom(r.Context())
	secret := totp.NewSecret()
	now := s.cfg.Now()
	s.enrol.put(ws.ID, secret, now.Add(enrolTimeout), now)
	v, err := s.totpView(r, secret)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "totp", v, http.StatusOK)
}

func (s *Server) enableTOTP(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	addr := addrFrom(r.Context())
	secret, ok := s.enrol.get(ws.ID, s.cfg.Now())
	if !ok {
		s.refuseSecurity(w, r, http.StatusConflict, "That setup expired. Start again and scan the new code.")
		return
	}
	refuse := func(err error) {
		status, msg, ok := factorMessage(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		v, verr := s.totpView(r, secret)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		v.Error = msg
		s.render(w, "totp", v, status)
	}
	password := r.PostFormValue("password")
	o, err := s.checkPassword(r.Context(), addr, password)
	if err != nil {
		refuse(err)
		return
	}
	if o.TOTP != nil {
		s.enrol.del(ws.ID)
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if !s.limiter.Allow(addr) {
		refuse(errThrottled)
		return
	}
	step, ok := totp.Verify(secret, r.PostFormValue("code"), s.cfg.Now(), 0)
	if !ok {
		s.limiter.Fail(addr)
		refuse(errBadCode)
		return
	}
	sealed, err := sealTOTP(r.Context(), password, secret)
	if err != nil {
		refuse(err)
		return
	}
	if _, err := s.cfg.Owner.Store.UpdateOwner(func(x *store.Owner) error {
		if x.PasswordHash != o.PasswordHash || x.TOTP != nil {
			return errChanged
		}
		x.TOTP, x.TOTPLastStep = sealed, step
		return nil
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	s.enrol.del(ws.ID)
	s.markFresh(r)
	s.limiter.Reset(addr)
	s.record(r, TOTPOn, "", "", nil)
	redirectNotice(w, r, securityTabs.url("", "signin"), "totp-on")
}

func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request) {
	o, _, err := s.checkFactors(r)
	if err != nil {
		s.refuseFactor(w, r, err)
		return
	}
	if o.TOTP == nil {
		http.Redirect(w, r, "/security", http.StatusSeeOther)
		return
	}
	if _, err := s.cfg.Owner.Store.UpdateOwner(func(x *store.Owner) error {
		x.TOTP = nil
		return nil
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	s.markFresh(r)
	s.limiter.Reset(addrFrom(r.Context()))
	s.record(r, TOTPOff, "", "", nil)
	redirectNotice(w, r, securityTabs.url("", "signin"), "totp-off")
}

// endSessions ends one session by its ID, or every other one.
func (s *Server) endSessions(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	id := r.PostFormValue("id")
	switch id {
	case "":
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "Choose a session to end.")
		return
	case "others":
		if err := s.cfg.Owner.Store.DeleteWebSessions(ws.ID); err != nil {
			s.fail(w, r, err)
			return
		}
		s.record(r, SessionsEnd, "", "", nil, "which", "others")
		redirectNotice(w, r, securityTabs.url("", "sessions"), "others-ended")
		return
	case ws.ID:
		s.logout(w, r)
		return
	}
	if err := s.cfg.Owner.Store.DeleteWebSessions("", id); err != nil {
		s.fail(w, r, err)
		return
	}
	s.record(r, SessionsEnd, "", "", nil, "which", "one")
	redirectNotice(w, r, securityTabs.url("", "sessions"), "session-ended")
}

type reauthData struct {
	TOTP     bool
	Password bool
	Passkey  bool
	Next     string
}

func (s *Server) reauthView(r *http.Request, next string) (view, error) {
	v := s.newView(r, "Confirm it's you", "")
	o, err := s.cfg.Owner.Store.GetOwner()
	if err != nil {
		return v, err
	}
	n, err := s.cfg.Owner.Store.CountPasskeys()
	v.Data = reauthData{
		TOTP: o.TOTP != nil, Password: o.PasswordLogin && o.HasPassword(),
		Passkey: n > 0, Next: safeNext(next),
	}
	return v, err
}

func (s *Server) reauthPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.reauthView(r, r.URL.Query().Get("next"))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "reauth", v, http.StatusOK)
}

func (s *Server) reauth(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.PostFormValue("next"))
	if _, _, err := s.checkFactors(r); err != nil {
		status, msg, ok := factorMessage(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		v, verr := s.reauthView(r, next)
		if verr != nil {
			s.fail(w, r, verr)
			return
		}
		v.Error = msg
		s.render(w, "reauth", v, status)
		return
	}
	s.markFresh(r)
	s.limiter.Reset(addrFrom(r.Context()))
	s.record(r, Reauth, "", "", nil, "method", "password")
	http.Redirect(w, r, next, http.StatusSeeOther) // #nosec G710 -- next went through safeNext: a local path only
}
