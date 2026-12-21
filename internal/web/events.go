package web

import (
	"errors"
	"net/http"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
)

// The GUI's own audit records: signing in and out, and the sign-in
// factors. A refused sign-in is an audit.AuthFailed record with endpoint
// web, the factor tried, and why.
//
//nolint:gosec // G101: event type names, not credentials
const (
	SignIn        = "web_signin"
	SignOut       = "web_signout"
	Reauth        = "web_reauth"
	SessionsEnd   = "web_sessions_end"
	PasswordSet   = "web_password_set"
	PasswordLogin = "web_password_login"
	TOTPOn        = "web_totp_on"
	TOTPOff       = "web_totp_off"
	PasskeyAdd    = "web_passkey_add"
	PasskeyRemove = "web_passkey_remove"
	PasskeyRename = "web_passkey_rename"
	// OutputRead is a tool run's full output, downloaded.
	OutputRead = "output_read"
)

// Why a sign-in was refused, for the record.
var (
	errWrongPassword = errors.New("wrong password")
	errWrongCode     = errors.New("wrong code")
	errTooMany       = errors.New("too many failures from this address")
	errTooManyCodes  = errors.New("too many wrong codes from every address")
	errUnknownKey    = errors.New("unknown passkey")
)

// who is the signed-in owner, for the audit record.
func who(r *http.Request) audit.Actor {
	return audit.Actor{Name: audit.Owner, Kind: access.KindOwner, Via: audit.ViaWeb, Addr: addrFrom(r.Context())}
}

// record writes one of the GUI's own audit records.
func (s *Server) record(r *http.Request, typ, target, subject string, err error, attrs ...any) {
	s.cfg.Owner.Audit.Record(audit.Event{Type: typ, Actor: who(r), Target: target, Subject: subject, Err: err, Attrs: attrs})
}

// authFailed records a refused sign-in or re-authentication.
func (s *Server) authFailed(addr, factor string, why error, attrs ...any) {
	s.cfg.Owner.Audit.Record(audit.Event{Type: audit.AuthFailed, Actor: audit.Actor{Via: audit.ViaWeb, Addr: addr}, Err: why,
		Attrs: append([]any{"endpoint", "web", "factor", factor}, attrs...)})
}
