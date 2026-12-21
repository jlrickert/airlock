package owner

import (
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// SSH endpoint records. A key's Subject is its name.
const (
	SSHKeyCreate = "sshkey_create"
	SSHKeyDelete = "sshkey_delete"
)

// AddSSHKey registers a public key for the SSH endpoint, bound to an agent
// token or else standing for the owner.
func (s *Service) AddSSHKey(who audit.Actor, name, publicKey, token string) (store.SSHKey, error) {
	k, err := s.Store.AddSSHKey(name, publicKey, token)
	if err != nil {
		return k, err
	}
	s.record(SSHKeyCreate, who, "", k.Name, nil, "fingerprint", k.Fingerprint, "token", k.Token)
	return k, nil
}

// DeleteSSHKey removes a registered key.
func (s *Service) DeleteSSHKey(who audit.Actor, name string) error {
	if err := s.Store.DeleteSSHKey(name); err != nil {
		return err
	}
	s.record(SSHKeyDelete, who, "", name, nil)
	return nil
}
