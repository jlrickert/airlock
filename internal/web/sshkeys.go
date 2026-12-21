package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
)

// addSSHKey registers a key for the SSH tunnel endpoint. It grants access
// to servers' tunnel ports, so it needs a fresh sign-in.
func (s *Server) addSSHKey(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	if !s.fresh(ws) {
		http.Redirect(w, r, "/reauth?next="+url.QueryEscape(securityTabs.url("", "ssh")), http.StatusSeeOther)
		return
	}
	_, err := s.cfg.Owner.AddSSHKey(who(r), strings.TrimSpace(r.PostFormValue("name")), r.PostFormValue("public_key"), r.PostFormValue("token"))
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "That token no longer exists.")
	case errors.Is(err, store.ErrExists):
		s.refuseSecurity(w, r, http.StatusConflict, "That name or key is already registered.")
	case errors.Is(err, store.ErrInvalid):
		msg := strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, strings.ToUpper(msg[:1])+msg[1:]+".")
	case err != nil:
		s.fail(w, r, err)
	default:
		redirectNotice(w, r, securityTabs.url("", "ssh")+"#ssh-keys", "ssh-key-added")
	}
}

func (s *Server) deleteSSHKey(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	err := s.cfg.Owner.DeleteSSHKey(who(r), name)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.refuseSecurity(w, r, http.StatusNotFound, "That key is no longer registered.")
	case err != nil:
		s.fail(w, r, err)
	default:
		redirectNotice(w, r, securityTabs.url("", "ssh")+"#ssh-keys", "ssh-key-removed")
	}
}

// revokeSSHCert revokes a certificate for the SSH endpoint. It only takes
// access away, so it needs no fresh sign-in.
func (s *Server) revokeSSHCert(w http.ResponseWriter, r *http.Request) {
	serial, err := strconv.ParseUint(r.PostFormValue("serial"), 10, 64)
	if err != nil {
		s.refuseSecurity(w, r, http.StatusNotFound, "There is no such certificate.")
		return
	}
	_, err = s.cfg.Owner.RevokeSSHCert(who(r), serial)
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.refuseSecurity(w, r, http.StatusNotFound, "There is no such certificate.")
	case err != nil:
		s.fail(w, r, err)
	default:
		redirectNotice(w, r, securityTabs.url("", "ssh")+"#ssh-certs", "ssh-cert-revoked")
	}
}

// setSSHEndpoint turns the SSH endpoint, or one way of logging in to it,
// on or off. Turning something on adds access, so it needs a fresh
// sign-in; turning it off does not.
func (s *Server) setSSHEndpoint(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Owner.SSHEndpoint == nil {
		s.refuseSecurity(w, r, http.StatusConflict, "The SSH endpoint is not configured on this gateway.")
		return
	}
	which, on := r.PostFormValue("switch"), r.PostFormValue("enabled") == "on"
	if which == "keys" && on && s.cfg.Owner.SSHEndpoint.CertsOnly {
		s.refuseSecurity(w, r, http.StatusConflict, "Registered keys are turned off in the gateway's configuration (ssh_endpoint.accept_keys).")
		return
	}
	if which != "endpoint" && which != "keys" && which != "certs" {
		s.refuseSecurity(w, r, http.StatusUnprocessableEntity, "There is no such switch.")
		return
	}
	if on && !s.freshFor(w, r) {
		return
	}
	switches := map[string]string{"endpoint": owner.SwitchSSHEndpoint, "keys": owner.SwitchSSHKeys, "certs": owner.SwitchSSHCerts}
	if err := s.cfg.Owner.SetSwitch(who(r), switches[which], on); err != nil {
		s.fail(w, r, err)
		return
	}
	// The notice is one of six fixed names, not text from the request.
	notices := map[string][2]string{
		"endpoint": {"ssh-endpoint-off", "ssh-endpoint-on"},
		"keys":     {"ssh-keys-off", "ssh-keys-on"},
		"certs":    {"ssh-certs-off", "ssh-certs-on"},
	}
	notice := notices[which][0]
	if on {
		notice = notices[which][1]
	}
	redirectNotice(w, r, securityTabs.url("", "ssh"), notice)
}
