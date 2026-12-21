package store

import (
	"bytes"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// bSSHKeys holds the owner's public keys for the SSH tunnel endpoint,
// keyed by name.
var bSSHKeys = bucket("ssh_keys")

// SSHKey is a public key that may log in to airlockd's SSH endpoint. With
// no Token it is the owner's own key and reaches whatever each connection
// offers. With a Token it is an agent's key: it can do exactly what that
// agent token allows (connections, tunnel ports, shells, addresses,
// expiry), and stops working when the token is revoked.
type SSHKey struct {
	Name string `json:"name"`
	// Token is the agent token whose scope the key is held to; empty for
	// the owner's keys.
	Token string `json:"token,omitempty"`
	// PublicKey is the key in authorized_keys form, without options.
	PublicKey   string    `json:"public_key"`
	Fingerprint string    `json:"fingerprint"`
	Comment     string    `json:"comment,omitempty"`
	Created     time.Time `json:"created"`
}

// minRSABits is the smallest RSA key accepted.
const minRSABits = 3072

// ParseSSHPublicKey reads one public key line. Options and certificates are
// refused: the endpoint has no use for either.
func ParseSSHPublicKey(line string) (ssh.PublicKey, string, error) {
	line = strings.TrimSpace(line)
	if strings.Contains(line, "\n") {
		return nil, "", invalid("give one public key, not several lines")
	}
	pk, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, "", invalid("not an OpenSSH public key (like ssh-ed25519 AAAA… you@host): %v", err)
	}
	if len(opts) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, "", invalid("give a bare public key, without options")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return nil, "", invalid("certificates are not accepted; give the plain public key")
	}
	if cpk, ok := pk.(ssh.CryptoPublicKey); ok && pk.Type() == ssh.KeyAlgoRSA {
		if k, ok := cpk.CryptoPublicKey().(interface{ Size() int }); ok && k.Size()*8 < minRSABits {
			return nil, "", invalid("RSA keys need at least %d bits; ed25519 is preferred", minRSABits)
		}
	}
	return pk, comment, nil
}

// AddSSHKey stores a public key under name. A key already stored under
// another name is refused. A non-empty token binds the key to that agent
// token's scope; it must exist and be an agent token.
func (s *Store) AddSSHKey(name, publicKey, token string) (SSHKey, error) {
	if err := checkName("ssh key", name); err != nil {
		return SSHKey{}, err
	}
	pk, comment, err := ParseSSHPublicKey(publicKey)
	if err != nil {
		return SSHKey{}, err
	}
	k := SSHKey{Name: name, Token: token, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))),
		Fingerprint: ssh.FingerprintSHA256(pk), Comment: comment, Created: s.now()}
	err = s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSSHKeys)
		if b.Get([]byte(name)) != nil {
			return exists("ssh key", name)
		}
		if token != "" {
			t, found, err := getToken(tx.Bucket(bTokens), token)
			if err != nil {
				return err
			}
			if !found {
				return notFound("token", token)
			}
			if t.Kind != TokenAgent {
				return invalid("a key can only be bound to an agent token; leave the token out for your own key")
			}
		}
		keys, err := listJSON[SSHKey](b)
		if err != nil {
			return err
		}
		for _, o := range keys {
			if o.Fingerprint == k.Fingerprint {
				return exists("ssh key with fingerprint "+k.Fingerprint+" as", o.Name)
			}
		}
		return putJSON(b, []byte(name), k)
	})
	return k, err
}

// ListSSHKeys returns the stored keys, oldest first.
func (s *Store) ListSSHKeys() ([]SSHKey, error) {
	var out []SSHKey
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[SSHKey](tx.Bucket(bSSHKeys))
		return err
	})
	sortBy(out, func(k SSHKey) time.Time { return k.Created })
	return out, err
}

// FindSSHKey returns the stored key equal to pk.
func (s *Store) FindSSHKey(pk ssh.PublicKey) (SSHKey, error) {
	keys, err := s.ListSSHKeys()
	if err != nil {
		return SSHKey{}, err
	}
	fp := ssh.FingerprintSHA256(pk)
	for _, k := range keys {
		if k.Fingerprint == fp {
			return k, nil
		}
	}
	return SSHKey{}, notFound("ssh key", fp)
}

// DeleteSSHKey removes a key.
func (s *Store) DeleteSSHKey(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bSSHKeys)
		if b.Get([]byte(name)) == nil {
			return notFound("ssh key", name)
		}
		return b.Delete([]byte(name))
	})
}
