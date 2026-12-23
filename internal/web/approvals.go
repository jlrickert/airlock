package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/jlrickert/airlock/internal/approval"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/wire"
)

// hiddenFields are request fields never shown on an approval page.
var hiddenFields = map[string]bool{
	"password": true, "private_key": true, "passphrase": true, "secret": true,
	"bundle": true, "bundle_passphrase": true, "value": true,
}

const hiddenValue = "[hidden]"

// secretPath matches a connection secret's endpoint, below the API prefix.
var secretPath = regexp.MustCompile(`^/connections/[^/]+/secrets/[^/]+$`)

// carriesSecrets reports whether a change's body may hold secrets: only
// credential, vault, database and connection secret requests do. Elsewhere a field
// named "secret" is just a name (a root, a var, a tool parameter) and the
// owner must see it.
func carriesSecrets(c approval.Change) bool {
	path, _, _ := strings.Cut(c.Path, "?")
	rest := strings.TrimPrefix(path, wire.Prefix)
	if secretPath.MatchString(rest) {
		return true
	}
	for _, p := range []string{"/credentials", "/vault", "/databases"} {
		if rest == p || strings.HasPrefix(rest, p+"/") {
			return true
		}
	}
	return false
}

// redact replaces secret fields at any depth.
func redact(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if hiddenFields[strings.ToLower(k)] {
				if val != nil && val != "" {
					x[k] = hiddenValue
				}
				continue
			}
			x[k] = redact(val)
		}
	case []any:
		for i := range x {
			x[i] = redact(x[i])
		}
	}
	return v
}

// summarize shows a change's body: JSON indented with secrets hidden.
func summarize(c approval.Change) string {
	if len(c.Body) == 0 {
		return ""
	}
	// Numbers stay as written: 1e400 does not fit a float64, but the
	// handler may still take it.
	dec := json.NewDecoder(bytes.NewReader(c.Body))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Sprintf("(%d bytes that are not JSON; not shown)", len(c.Body))
	}
	if carriesSecrets(c) {
		v = redact(v)
	}
	return strings.TrimSuffix(indentJSON(v), "\n")
}

var scriptPath = regexp.MustCompile(`^` + regexp.QuoteMeta(wire.Prefix) + `/scripts/([a-z][a-z0-9_]{1,63})$`)

// scriptChanges compares a script create or update with the live version.
func (s *Server) scriptChanges(c approval.Change) []diffSection {
	path, _, _ := strings.Cut(c.Path, "?")
	var name string
	switch {
	case c.Method == http.MethodPut && scriptPath.MatchString(path):
		name = scriptPath.FindStringSubmatch(path)[1]
	case c.Method == http.MethodPost && path == wire.Prefix+"/scripts":
	default:
		return nil
	}
	var in wire.ScriptSave
	if err := json.Unmarshal(c.Body, &in); err != nil {
		return nil
	}
	var liveDef, liveBody string
	if name != "" {
		if _, v, err := s.cfg.Owner.Store.GetScript(name); err == nil {
			liveDef, liveBody = indentJSON(v.Definition), string(v.Body)
		}
	}
	var out []diffSection
	for _, part := range []struct{ title, a, b string }{
		{"Definition", liveDef, indentJSON(in.Definition)},
		{"Script", liveBody, in.Body},
	} {
		out = append(out, diffOf(part.title, part.a, part.b, "Live line", "Proposed line"))
	}
	return out
}

type approvalRow struct {
	approval.Change
	What string
}

// what names a change for people: the API path without its prefix.
func what(c approval.Change) string {
	return c.Method + " " + strings.TrimPrefix(c.Path, wire.Prefix)
}

func (s *Server) approvalsPage(w http.ResponseWriter, r *http.Request) {
	var rows []approvalRow
	for _, c := range s.cfg.Approvals.Pending() {
		rows = append(rows, approvalRow{c, what(c)})
	}
	s.show(w, r, "approvals", "Approvals", "/approvals", rows, http.StatusOK)
}

type approvalData struct {
	approvalRow
	Summary  string
	Sections []diffSection
	Pending  bool
}

func (s *Server) approvalPage(w http.ResponseWriter, r *http.Request) {
	c, ok := s.cfg.Approvals.Get(r.PathValue("id"))
	if !ok {
		s.notFound(w, r)
		return
	}
	d := approvalData{approvalRow: approvalRow{c, what(c)}, Summary: summarize(c), Pending: c.State == approval.StatePending}
	d.Sections = s.scriptChanges(c)
	s.show(w, r, "approval", "Approve "+d.What, "/approvals", d, http.StatusOK)
}

func ceremonyKey(r *http.Request, id string) string {
	ws, _ := sessionFrom(r.Context())
	return "approve:" + ws.ID + ":" + id
}

// approvalOptions starts the passkey assertion that approves one change.
// User verification is required: a touch alone does not approve.
func (s *Server) approvalOptions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if c, ok := s.cfg.Approvals.Get(id); !ok || c.State != approval.StatePending {
		jsonError(w, http.StatusNotFound, "This change is no longer waiting.")
		return
	}
	u, err := s.loadOwner(false)
	if err != nil || len(u.creds) == 0 {
		jsonError(w, http.StatusNotFound, "No passkey is registered for this gateway.")
		return
	}
	assertion, sd, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		s.cfg.Log.Error("web: approval options", "err", err)
		jsonError(w, http.StatusInternalServerError, "Something went wrong.")
		return
	}
	s.hold(&s.ceremonies, ceremonyKey(r, id), sd)
	writeJSON(w, http.StatusOK, assertion.Response)
}

// approveChange checks the passkey assertion and runs the change.
func (s *Server) approveChange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	addr := addrFrom(r.Context())
	if !s.limiter.Allow(addr) {
		jsonError(w, http.StatusTooManyRequests, errThrottled.msg)
		return
	}
	sd, ok := s.take(&s.ceremonies, ceremonyKey(r, id))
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
		s.record(r, approval.ChangeApproved, "", id, err, "passkey", pk.Name)
		jsonError(w, http.StatusUnauthorized, "The passkey was not accepted.")
		return
	}
	s.recordUse(pk.ID, cred)
	s.limiter.Reset(addr)
	c, err := s.cfg.Approvals.Approve(id)
	switch {
	case errors.Is(err, approval.ErrClosed):
		jsonError(w, http.StatusServiceUnavailable, "The gateway is shutting down; the change was not run.")
		return
	case err != nil:
		jsonError(w, http.StatusNotFound, "This change is no longer waiting.")
		return
	}
	s.record(r, approval.ChangeApproved, "", id, nil, "method", c.Method, "path", c.Path, "token", c.Token, "passkey", pk.Name)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": noticeURL("/approvals", "change-approved")})
}

func (s *Server) denyChange(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := s.cfg.Approvals.Deny(id)
	if err != nil {
		redirectNotice(w, r, "/approvals", "change-gone")
		return
	}
	s.record(r, approval.ChangeDenied, "", id, nil, "method", c.Method, "path", c.Path, "token", c.Token)
	redirectNotice(w, r, "/approvals", "change-denied")
}

// setCLIApproval turns passkey approval of CLI changes on or off. Turning
// it off needs a recent full sign-in; turning it on does not.
func (s *Server) setCLIApproval(w http.ResponseWriter, r *http.Request) {
	on := r.PostFormValue("enabled") == "on"
	ws, _ := sessionFrom(r.Context())
	if !on && !s.fresh(ws) {
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape(securityTabs.url("", "cli")), http.StatusSeeOther)
		return
	}
	if err := s.cfg.Owner.SetSwitch(who(r), owner.SwitchCLIApproval, on); err != nil {
		s.fail(w, r, err)
		return
	}
	notice := "approval-on"
	if !on {
		notice = "approval-off"
	}
	redirectNotice(w, r, securityTabs.url("", "cli"), notice)
}
