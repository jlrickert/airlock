package store

import (
	"fmt"
	"net/netip"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/vault"
)

var bCredentials = bucket("credentials")

// Credential kinds.
const (
	CredentialSSHKey   = "ssh_key"
	CredentialPassword = "password"
	// CredentialSSHCA is a certificate authority's key. A login mints a
	// throwaway key and a certificate for it that lasts minutes; the
	// server trusts the authority (TrustedUserCAKeys or a cert-authority
	// line), so no long-lived login key exists.
	CredentialSSHCA = "ssh_ca"
)

// Certificate lifetimes for ssh_ca credentials. A certificate only has to
// outlast the login, so the default is short.
const (
	DefaultCertTTL = 5 * time.Minute
	MinCertTTL     = time.Minute
	MaxCertTTL     = 24 * time.Hour
)

// Credential is a login secret sealed by the vault. Only the public parts
// are ever shown.
type Credential struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	User        string `json:"user,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// CertTTL is how long an ssh_ca credential's certificates last; zero
	// means DefaultCertTTL.
	CertTTL spec.Duration `json:"cert_ttl,omitempty"`
	// SourceAddresses are CIDRs an ssh_ca credential's certificates may
	// be used from (airlockd's own addresses); empty leaves them open.
	SourceAddresses []string  `json:"source_addresses,omitempty"`
	Created         time.Time `json:"created"`
	Updated         time.Time `json:"updated"`
}

// TTL is how long the credential's certificates last.
func (c Credential) TTL() time.Duration {
	if c.CertTTL > 0 {
		return time.Duration(c.CertTTL)
	}
	return DefaultCertTTL
}

// SourcePrefixes are SourceAddresses, parsed.
func (c Credential) SourcePrefixes() []netip.Prefix {
	out := make([]netip.Prefix, 0, len(c.SourceAddresses))
	for _, a := range c.SourceAddresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// credentialRecord is a credential as stored: the public parts and the
// sealed secret.
type credentialRecord struct {
	Credential
	Sealed []byte `json:"sealed"`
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
	err = s.db.Update(func(tx *bolt.Tx) error {
		creds := tx.Bucket(bCredentials)
		old, found, err := getJSON[credentialRecord](creds, c.Name)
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
		return putJSON(creds, []byte(c.Name), credentialRecord{Credential: c, Sealed: sealed})
	})
	return c, err
}

// GetCredential returns a credential without its secret.
func (s *Store) GetCredential(name string) (Credential, error) {
	c, err := s.credential(name)
	return c.Credential, err
}

func (s *Store) credential(name string) (credentialRecord, error) {
	var c credentialRecord
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		c, found, err = getJSON[credentialRecord](tx.Bucket(bCredentials), name)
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
		return c.Credential, nil, err
	}
	secret, err := k.Open(credentialAAD(c.Name), c.Sealed)
	if err != nil {
		return c.Credential, nil, fmt.Errorf("credential %q: %w", name, err)
	}
	return c.Credential, secret, nil
}

// ListCredentials returns all credentials without secrets.
func (s *Store) ListCredentials() ([]Credential, error) {
	var out []Credential
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		recs, err := listJSON[credentialRecord](tx.Bucket(bCredentials))
		for _, r := range recs {
			out = append(out, r.Credential)
		}
		return err
	})
	return out, err
}

// DeleteCredential removes a credential. It refuses while a connection
// uses it, or while it is the default for new connections.
func (s *Store) DeleteCredential(name string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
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
		st, _, err := getJSON[Settings](tx.Bucket(bMeta), string(keySettings))
		if err != nil {
			return err
		}
		if st.NewConnection.Credential == name {
			return fmt.Errorf("credential %q is the default for new connections (Settings): %w", name, ErrInUse)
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
	case CredentialSSHCA:
		if c.PublicKey == "" {
			return invalid("credential %s: ssh_ca needs a public key", c.Name)
		}
	default:
		return invalid("credential %s: kind must be ssh_key, password or ssh_ca", c.Name)
	}
	if c.Kind != CredentialSSHCA && (c.CertTTL != 0 || len(c.SourceAddresses) > 0) {
		return invalid("credential %s: cert_ttl and source_addresses are only for kind ssh_ca", c.Name)
	}
	if d := time.Duration(c.CertTTL); d != 0 && (d < MinCertTTL || d > MaxCertTTL) {
		return invalid("credential %s: cert_ttl must be between %s and %s", c.Name, MinCertTTL, MaxCertTTL)
	}
	for _, a := range c.SourceAddresses {
		if p, err := netip.ParsePrefix(a); err != nil || p != p.Masked() {
			return invalid("credential %s: source address %q is not a CIDR such as 203.0.113.7/32", c.Name, a)
		}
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
	sealed := make([]credentialRecord, len(batch))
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
		sealed[i] = credentialRecord{Credential: in.Credential, Sealed: ct}
	}
	var out []ImportResult
	err := s.db.Update(func(tx *bolt.Tx) error {
		creds := tx.Bucket(bCredentials)
		now := s.now()
		for _, c := range sealed {
			old, found, err := getJSON[credentialRecord](creds, c.Name)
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
