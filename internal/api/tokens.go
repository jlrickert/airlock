package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) listTokens(w http.ResponseWriter, _ *http.Request) error {
	ts, err := s.Owner.Store.ListTokens()
	if err != nil {
		return err
	}
	return ok(w, nonNil(ts))
}

func (s *Server) getToken(w http.ResponseWriter, r *http.Request) error {
	t, err := s.Owner.Store.GetToken(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, t)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) error {
	var in store.Token
	if err := decode(r, &in); err != nil {
		return err
	}
	t, secret, err := s.Owner.CreateToken(who(r), in)
	if err != nil {
		return err
	}
	return created(w, wire.TokenCreated{Token: t, Secret: secret})
}

func (s *Server) updateToken(w http.ResponseWriter, r *http.Request) error {
	var in store.Token
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("tokens cannot be renamed")
	}
	t, err := s.Owner.UpdateToken(who(r), name, in)
	if err != nil {
		return err
	}
	return ok(w, t)
}

// tokenTools lists what a token's scope resolves to now: each tool with
// the connections it may run on.
func (s *Server) tokenTools(w http.ResponseWriter, r *http.Request) error {
	t, err := s.Owner.Store.GetToken(r.PathValue("name"))
	if err != nil {
		return err
	}
	if s.Tools == nil {
		return badRequest("no gateway configured")
	}
	tools, err := s.Tools.ToolsFor(t)
	if err != nil {
		return err
	}
	return ok(w, tools)
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.RevokeToken(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) getSession(w http.ResponseWriter, r *http.Request) error {
	t, _ := tokenFrom(r.Context())
	return ok(w, wire.SessionInfo{Name: t.Name, Kind: t.Kind, Expires: t.Expires})
}
