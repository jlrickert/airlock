package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/store"
)

// getSettings is GET /settings: the owner's preferences.
func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) error {
	return ok(w, s.Owner.Store.Settings())
}

// putSettings is PUT /settings: it replaces them all.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) error {
	var in store.Settings
	if err := decode(r, &in); err != nil {
		return err
	}
	out, err := s.Owner.UpdateSettings(who(r), "all", func(st *store.Settings) { *st = in })
	if err != nil {
		return err
	}
	return ok(w, out)
}
