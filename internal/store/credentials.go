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
	if err := checkCredential(c, secret); err != nil {
		return c, err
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

// CredentialInput is one credential of a batch.
type CredentialInput struct {
	Credential Credential
	Secret     []byte
}

// Import results.
const (
	ActionCreated  = "created"
	ActionReplaced = "replaced"
)

// ImportResult says what happened to one item of a batch.
type ImportResult struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

func checkCredential(c Credential, secret []byte) error {
	if err := checkName("credential", c.Name); err != nil {
		return err
	}
	switch c.Kind {
	case CredentialSSHKey:
		if c.PublicKey == "" {
			return invalid("credential %s: ssh_key needs a public key", c.Name)
		}
	case CredentialPassword:
		if c.User == "" {
			return invalid("credential %s: password needs a user", c.Name)
		}
	default:
		return invalid("credential %s: kind must be ssh_key or password", c.Name)
	}
	if len(secret) == 0 {
		return invalid("credential %s: secret is empty", c.Name)
	}
	return nil
}

// PutCredentials stores a batch in one transaction: all or nothing.
// Existing names are refused unless replace is set.
func (s *Store) PutCredentials(batch []CredentialInput, k *vault.Keyring, replace bool) ([]ImportResult, error) {
	seen := map[string]bool{}
	sealed := make([]Credential, len(batch))
	for i, in := range batch {
		if err := checkCredential(in.Credential, in.Secret); err != nil {
			return nil, err
		}
		if seen[in.Credential.Name] {
			return nil, invalid("credential %s appears twice", in.Credential.Name)
		}
		seen[in.Credential.Name] = true
		ct, err := k.Seal(credentialAAD(in.Credential.Name), in.Secret)
		if err != nil {
			return nil, err
		}
		sealed[i] = in.Credential
		sealed[i].Sealed = ct
	}
	var out []ImportResult
	err := s.update(func(tx *bolt.Tx) error {
		creds := tx.Bucket(bCredentials)
		now := s.now()
		for _, c := range sealed {
			old, found, err := getJSON[Credential](creds, c.Name)
			if err != nil {
				return err
			}
			action := ActionCreated
			c.Created = now
			if found {
				if !replace {
					return exists("credential", c.Name)
				}
				action, c.Created = ActionReplaced, old.Created
			}
			c.Updated = now
			if err := putJSON(creds, []byte(c.Name), c); err != nil {
				return err
			}
			out = append(out, ImportResult{Name: c.Name, Action: action})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// ExportCredentials opens the named credentials (all if names is empty).
func (s *Store) ExportCredentials(names []string, k *vault.Keyring) ([]CredentialInput, error) {
	all, err := s.ListCredentials()
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	filter := len(names) > 0
	var out []CredentialInput
	for _, c := range all {
		if filter && !want[c.Name] {
			continue
		}
		delete(want, c.Name)
		pub, secret, err := s.CredentialSecret(c.Name, k)
		if err != nil {
			return nil, err
		}
		out = append(out, CredentialInput{Credential: pub, Secret: secret})
	}
	for n := range want {
		return nil, notFound("credential", n)
	}
	return out, nil
}
