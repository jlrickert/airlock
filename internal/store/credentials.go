package store

import (
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/vault"
)

// Credential kinds.
const (
	CredentialSSHKey   = "ssh_key"
	CredentialPassword = "password"
)

// Credential is a login secret sealed by the vault. Only the public parts
// are ever shown.
type Credential struct {
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	User        string    `json:"user,omitempty"`
	PublicKey   string    `json:"public_key,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
	Sealed      []byte    `json:"sealed"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

// Public returns the credential without its sealed secret.
func (c Credential) Public() Credential {
	c.Sealed = nil
	return c
}

func credentialAAD(name string) string { return vault.AAD("credentials", name, "secret") }

// PutCredential seals secret with the keyring and stores the credential.
// With replace false an existing name is refused.
func (s *Store) PutCredential(c Credential, secret []byte, k *vault.Keyring, replace bool) (Credential, error) {
	if err := checkName("credential", c.Name); err != nil {
		return c, err
	}
	switch c.Kind {
	case CredentialSSHKey:
		if c.PublicKey == "" {
			return c, invalid("ssh_key credential needs a public key")
		}
	case CredentialPassword:
		if c.User == "" {
			return c, invalid("password credential needs a user")
		}
	default:
		return c, invalid("credential kind must be ssh_key or password")
	}
	if len(secret) == 0 {
		return c, invalid("credential secret is empty")
	}
	sealed, err := k.Seal(credentialAAD(c.Name), secret)
	if err != nil {
		return c, err
	}
	c.Sealed = sealed
	err = s.update(func(tx *bolt.Tx) error {
		creds := tx.Bucket(bCredentials)
		old, found, err := getJSON[Credential](creds, c.Name)
		if err != nil {
			return err
		}
		now := s.now()
		if found {
			if !replace {
				return exists("credential", c.Name)
			}
			c.Created = old.Created
		} else {
			c.Created = now
		}
		c.Updated = now
		return putJSON(creds, []byte(c.Name), c)
	})
	return c.Public(), err
}

// GetCredential returns a credential without its secret.
func (s *Store) GetCredential(name string) (Credential, error) {
	c, err := s.credential(name)
	return c.Public(), err
}

func (s *Store) credential(name string) (Credential, error) {
	var c Credential
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		c, found, err = getJSON[Credential](tx.Bucket(bCredentials), name)
		if err == nil && !found {
			err = notFound("credential", name)
		}
		return err
	})
	return c, err
}

// CredentialSecret opens a credential's secret.
func (s *Store) CredentialSecret(name string, k *vault.Keyring) (Credential, []byte, error) {
	c, err := s.credential(name)
	if err != nil {
		return c, nil, err
	}
	secret, err := k.Open(credentialAAD(c.Name), c.Sealed)
	if err != nil {
		return c.Public(), nil, fmt.Errorf("credential %q: %w", name, err)
	}
	return c.Public(), secret, nil
}

// ListCredentials returns all credentials without secrets.
func (s *Store) ListCredentials() ([]Credential, error) {
	var out []Credential
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Credential](tx.Bucket(bCredentials))
		return err
	})
	for i := range out {
		out[i] = out[i].Public()
	}
	return out, err
}

// DeleteCredential removes a credential. It refuses while a connection
// uses it.
func (s *Store) DeleteCredential(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		creds := tx.Bucket(bCredentials)
		if creds.Get([]byte(name)) == nil {
			return notFound("credential", name)
		}
		conns, err := listJSON[Connection](tx.Bucket(bConnections))
		if err != nil {
			return err
		}
		var users []string
		for _, c := range conns {
			if c.Credential == name {
				users = append(users, c.Name)
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("credential %q is used by connections %v: %w", name, users, ErrInUse)
		}
		return creds.Delete([]byte(name))
	})
}
