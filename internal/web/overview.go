package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/live"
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
	if s.cfg.Owner.Shells != nil && s.cfg.Owner.Recordings != nil {
		d.Shells = true
		d.OpenShells = len(s.cfg.Owner.Live.Shells())
	}
	if s.cfg.Owner.Tunnels != nil {
		d.Tunnels = true
		for _, n := range s.cfg.Owner.Live.Active(live.Tunnel) {
			d.OpenTunnels += n
		}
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
	// Tunnels is whether tunnels are on; OpenTunnels counts them.
	Tunnels     bool
	OpenTunnels int
	// Shells is whether shells are on; OpenShells counts them.
	Shells     bool
	OpenShells int
}
