package store

import (
	"encoding/binary"
	"errors"
	"slices"
	"strconv"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/vault"
)

// bSSHCerts holds the certificates the SSH endpoint's authority has
// issued, keyed by serial (8 bytes, big-endian).
var bSSHCerts = bucket("ssh_certs")

// keySSHCA is the SSH endpoint's certificate authority, in meta.
var keySSHCA = []byte("ssh_ca")

// certKeep is how long an expired certificate stays listed.
const certKeep = 7 * 24 * time.Hour

// SSHCA is the certificate authority that signs the owner's certificates
// for the SSH endpoint. Its private key is sealed by the vault; the public
// key is enough to check a certificate, so logins work while sealed.
type SSHCA struct {
	// PublicKey is the authority's key as an authorized_keys line.
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
	Created     time.Time `json:"created"`
}

// sshCARecord is the authority as stored: the public parts and the
// sealed private key.
type sshCARecord struct {
	SSHCA
	Sealed []byte `json:"sealed"`
}

func sshCAAAD() string { return vault.AAD("meta", "ssh_ca", "private_key") }

// SSHCert records one issued certificate: enough to list it, to revoke
// it, and to match a login to it. The certificate itself is not kept.
type SSHCert struct {
	Serial uint64 `json:"serial"`
	// KeyID is what the endpoint and its audit log call the certificate.
	KeyID string `json:"key_id"`
	// Fingerprint is of the key the certificate was issued for.
	Fingerprint string `json:"fingerprint"`
	// Connections are its principals: the connections it may reach.
	Connections []string  `json:"connections"`
	IssuedBy    string    `json:"issued_by,omitempty"`
	Issued      time.Time `json:"issued"`
	Expires     time.Time `json:"expires"`
	// Revoked is when it was revoked; zero while it stands.
	Revoked time.Time `json:"revoked,omitzero"`
}

// Live reports whether the certificate may still be used at now.
func (c SSHCert) Live(now time.Time) bool {
	return c.Revoked.IsZero() && now.Before(c.Expires)
}

func serialKey(serial uint64) []byte {
	return binary.BigEndian.AppendUint64(nil, serial)
}

// GetSSHCA returns the endpoint's authority without its private key;
// ErrNotFound until a first certificate is issued.
func (s *Store) GetSSHCA() (SSHCA, error) {
	ca, err := s.sshCA()
	return ca.SSHCA, err
}

func (s *Store) sshCA() (sshCARecord, error) {
	var ca sshCARecord
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		ca, found, err = getJSON[sshCARecord](tx.Bucket(bMeta), string(keySSHCA))
		if err == nil && !found {
			err = notFound("ssh certificate authority", "endpoint")
		}
		return err
	})
	return ca, err
}

// SSHCASigner returns the authority's signer, making the authority on
// first use.
func (s *Store) SSHCASigner(k *vault.Keyring) (ssh.Signer, SSHCA, error) {
	if k == nil {
		return nil, SSHCA{}, vault.ErrSealed
	}
	ca, err := s.sshCA()
	if errors.Is(err, ErrNotFound) {
		ca, err = s.makeSSHCA(k)
	}
	if err != nil {
		return nil, SSHCA{}, err
	}
	private, err := k.Open(sshCAAAD(), ca.Sealed)
	if err != nil {
		return nil, SSHCA{}, err
	}
	signer, err := sshkey.Signer(private)
	if err != nil {
		return nil, SSHCA{}, err
	}
	return signer, ca.SSHCA, nil
}

// makeSSHCA makes and stores the authority, unless another caller just
// did, whose authority it then returns.
func (s *Store) makeSSHCA(k *vault.Keyring) (sshCARecord, error) {
	var ca sshCARecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bMeta)
		var found bool
		var err error
		if ca, found, err = getJSON[sshCARecord](meta, string(keySSHCA)); err != nil || found {
			return err
		}
		key, err := sshkey.Generate("airlock ssh endpoint ca")
		if err != nil {
			return err
		}
		sealed, err := k.Seal(sshCAAAD(), key.Private)
		if err != nil {
			return err
		}
		ca = sshCARecord{SSHCA: SSHCA{PublicKey: key.Public, Fingerprint: key.Fingerprint, Created: s.now()}, Sealed: sealed}
		return putJSON(meta, keySSHCA, ca)
	})
	return ca, err
}

// IssueSSHCert reserves the next serial, has sign make the certificate
// with it, and records c with that serial. Nothing is recorded when sign
// fails. Certificates that expired over a week ago are dropped.
func (s *Store) IssueSSHCert(c SSHCert, sign func(serial uint64) error) (SSHCert, error) {
	if len(c.Connections) == 0 {
		return c, invalid("a certificate needs at least one connection")
	}
	if !c.Expires.After(s.now()) {
		return c, invalid("the certificate would already have expired")
	}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSSHCerts)
		old, err := listJSON[SSHCert](b)
		if err != nil {
			return err
		}
		cutoff := s.now().Add(-certKeep)
		for _, o := range old {
			if o.Expires.Before(cutoff) {
				if err := b.Delete(serialKey(o.Serial)); err != nil {
					return err
				}
			}
		}
		if c.Serial, err = b.NextSequence(); err != nil {
			return err
		}
		c.Issued = s.now()
		if c.KeyID == "" {
			c.KeyID = "owner:" + strconv.FormatUint(c.Serial, 10)
		}
		slices.Sort(c.Connections)
		c.Connections = slices.Compact(c.Connections)
		if err := sign(c.Serial); err != nil {
			return err
		}
		return putJSON(b, serialKey(c.Serial), c)
	})
	return c, err
}

// GetSSHCert returns the record of an issued certificate.
func (s *Store) GetSSHCert(serial uint64) (SSHCert, error) {
	var c SSHCert
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		c, found, err = getJSON[SSHCert](tx.Bucket(bSSHCerts), string(serialKey(serial)))
		if err == nil && !found {
			err = notFound("ssh certificate", strconv.FormatUint(serial, 10))
		}
		return err
	})
	return c, err
}

// ListSSHCerts returns issued certificates, newest first.
func (s *Store) ListSSHCerts() ([]SSHCert, error) {
	var out []SSHCert
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[SSHCert](tx.Bucket(bSSHCerts))
		return err
	})
	slices.SortFunc(out, func(a, b SSHCert) int {
		if a.Serial > b.Serial {
			return -1
		}
		return 1
	})
	return out, err
}

// RevokeSSHCert marks a certificate revoked: the endpoint refuses it from
// then on and ends its sessions. Revoking twice keeps the first time.
func (s *Store) RevokeSSHCert(serial uint64) (SSHCert, error) {
	var c SSHCert
	err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSSHCerts)
		var found bool
		var err error
		if c, found, err = getJSON[SSHCert](b, string(serialKey(serial))); err != nil {
			return err
		}
		if !found {
			return notFound("ssh certificate", strconv.FormatUint(serial, 10))
		}
		if !c.Revoked.IsZero() {
			return nil
		}
		c.Revoked = s.now()
		return putJSON(b, serialKey(serial), c)
	})
	return c, err
}
