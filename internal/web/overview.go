package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	st, err := s.cfg.Owner.Status()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	v := s.newView(r, "Overview", "/")
	d := overviewData{Status: st}
	if s.cfg.Devices != nil {
		d.PendingLogins = s.cfg.Devices.Pending()
	}
	v.Data = d
	if st.Vault.Sealed {
		v.Warning = "The vault is sealed: no tool can run until it is unlocked."
	}
	s.render(w, "overview", v, http.StatusOK)
}

type overviewData struct {
	wire.Status
	// PendingLogins counts airlock login requests waiting on /device.
	PendingLogins int
}
