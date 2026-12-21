package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/wire"
)

var errNoShells = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "shells are not enabled on this gateway"}}

// createShell issues a single-use shell grant for the calling owner or
// CLI session. Like every owner change it waits for the passkey when
// approval is on, so each airlock shell is approved once.
func (s *Server) createShell(w http.ResponseWriter, r *http.Request) error {
	var in wire.ShellRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	tok, _ := tokenFrom(r.Context())
	g, err := s.Owner.GrantShell(who(r), tok, in.Connection)
	if err != nil {
		return err
	}
	return created(w, g)
}

func (s *Server) listShells(w http.ResponseWriter, _ *http.Request) error {
	if s.Owner.Shells == nil {
		return errNoShells
	}
	return ok(w, wire.ShellStatus{Sessions: s.Owner.Live.Shells(), Limits: limitView(s.Owner.Shells.Limits())})
}

// endShell ends an open session. It only takes access away, so it needs
// no approval.
func (s *Server) endShell(w http.ResponseWriter, r *http.Request) error {
	if s.Owner.Shells == nil {
		return errNoShells
	}
	if err := s.Owner.End(who(r), live.Shell, r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}
