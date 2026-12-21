package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) listSSHKeys(w http.ResponseWriter, _ *http.Request) error {
	keys, err := s.Owner.Store.ListSSHKeys()
	if err != nil {
		return err
	}
	return ok(w, nonNil(keys))
}

// addSSHKey registers a key. Like every owner change it waits for the
// passkey when approval is on.
func (s *Server) addSSHKey(w http.ResponseWriter, r *http.Request) error {
	var in wire.SSHKeyRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	k, err := s.Owner.AddSSHKey(who(r), in.Name, in.PublicKey, in.Token)
	if err != nil {
		return err
	}
	return created(w, k)
}

func (s *Server) deleteSSHKey(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteSSHKey(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}
