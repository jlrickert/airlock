package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/api"
)

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	st, err := api.StatusOf(s.cfg.Store, s.cfg.Vault)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.newView(r, "Overview", "/")
	v.Data = st
	if st.Vault.Sealed {
		v.Warning = "The vault is sealed: no tool can run until it is unlocked."
	}
	s.render(w, "overview", v, http.StatusOK)
}
