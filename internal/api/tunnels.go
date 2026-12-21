package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/wire"
)

func limitView(l live.Limits) wire.LimitView {
	return wire.LimitView{PerConnection: l.PerConnection, IdleTimeout: l.IdleTimeout.String(), MaxDuration: l.MaxDuration.String()}
}

var errNoTunnels = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "tunnels are not enabled on this gateway"}}

// createTunnel issues a grant for the calling owner or CLI session. Like
// every owner change it waits for the passkey when approval is on, so
// each airlock tunnel open is approved once.
func (s *Server) createTunnel(w http.ResponseWriter, r *http.Request) error {
	var in wire.TunnelRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	tok, _ := tokenFrom(r.Context())
	g, err := s.Owner.GrantTunnel(who(r), tok, in)
	if err != nil {
		return err
	}
	return created(w, g)
}

// deleteTunnel drops a grant (airlock tunnel open does on exit). Open
// tunnels made with it end at their next check.
func (s *Server) deleteTunnel(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Tunnels == nil {
		return errNoTunnels
	}
	if err := s.Owner.RevokeGrant(who(r), r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) listTunnels(w http.ResponseWriter, _ *http.Request) error {
	o := s.Owner
	if o.Tunnels == nil {
		return errNoTunnels
	}
	return ok(w, wire.TunnelStatus{Grants: nonNil(o.Access.Grants.List()), Tunnels: o.Live.Tunnels(), Open: o.Live.Active(live.Tunnel),
		Limits: limitView(o.Tunnels.Limits())})
}

// endTunnel closes an open tunnel. Like revoking a grant it only takes
// access away, so it needs no approval.
func (s *Server) endTunnel(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Tunnels == nil {
		return errNoTunnels
	}
	if err := s.Owner.End(who(r), live.Tunnel, r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}

var errNoLogins = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "the SSH endpoint is not enabled on this gateway"}}

func (s *Server) listSSHLogins(w http.ResponseWriter, _ *http.Request) error {
	if s.Owner.Live == nil {
		return errNoLogins
	}
	return ok(w, wire.SSHLoginStatus{Logins: s.Owner.Live.Logins()})
}

// endSSHLogin closes a login to the SSH endpoint with the tunnels and
// shells open on it. It only takes access away, so it needs no approval.
func (s *Server) endSSHLogin(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Live == nil {
		return errNoLogins
	}
	if err := s.Owner.End(who(r), live.Login, r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}
