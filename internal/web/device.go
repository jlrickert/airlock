package web

import (
	"net/http"
	"net/url"

	"github.com/jlrickert/airlock/internal/approval"
)

type deviceData struct {
	Code   string
	Device *approval.Device
	Fresh  bool
	Error  string
}

func (s *Server) renderDevice(w http.ResponseWriter, r *http.Request, code, problem string, status int) {
	d := deviceData{Code: code, Error: problem}
	if code != "" && problem == "" {
		if dev, ok := s.cfg.Devices.Lookup(code); ok {
			d.Device, d.Code = &dev, dev.UserCode
		} else {
			d.Error, status = "No login is waiting for that code. Codes last 10 minutes; run airlock login again for a new one.", http.StatusUnprocessableEntity
		}
	}
	ws, _ := sessionFrom(r.Context())
	d.Fresh = s.fresh(ws)
	s.show(w, r, "device", "CLI login", "/device", d, status)
}

// devicePage asks for the code airlock login printed, then shows who is
// asking so the owner can compare before approving.
func (s *Server) devicePage(w http.ResponseWriter, r *http.Request) {
	s.renderDevice(w, r, r.URL.Query().Get("code"), "", http.StatusOK)
}

// approveDevice gives the waiting CLI an owner session. It needs a recent
// full sign-in; without one it goes through /reauth and back to the code.
func (s *Server) approveDevice(w http.ResponseWriter, r *http.Request) {
	code := approval.NormalizeUserCode(r.PostFormValue("code"))
	ws, _ := sessionFrom(r.Context())
	if !s.fresh(ws) {
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape("/device?code="+code), http.StatusSeeOther)
		return
	}
	dev, err := s.cfg.Devices.Approve(code)
	if err != nil {
		s.renderDevice(w, r, code, "That login is no longer waiting. Run airlock login again for a new code.", http.StatusUnprocessableEntity)
		return
	}
	s.record(r, approval.DeviceApproved, "", dev.Client, nil, "client_addr", dev.Addr)
	redirectNotice(w, r, "/device", "device-approved")
}

func (s *Server) denyDevice(w http.ResponseWriter, r *http.Request) {
	code := approval.NormalizeUserCode(r.PostFormValue("code"))
	dev, err := s.cfg.Devices.Deny(code)
	if err != nil {
		s.renderDevice(w, r, code, "That login is no longer waiting.", http.StatusUnprocessableEntity)
		return
	}
	s.record(r, approval.DeviceDenied, "", dev.Client, nil, "client_addr", dev.Addr)
	redirectNotice(w, r, "/device", "device-denied")
}
