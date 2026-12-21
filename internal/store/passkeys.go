package store

import (
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

var bPasskeys = bucket("passkeys")

// Passkey is a registered WebAuthn credential.
type Passkey struct {
	ID         string          `json:"id"` // base64url credential ID
	Name       string          `json:"name"`
	Credential json.RawMessage `json:"credential"` // webauthn.Credential
	Created    time.Time       `json:"created"`
	LastUsed   time.Time       `json:"last_used,omitzero"`
}

// ListPasskeys returns the passkeys, oldest first.
func (s *Store) ListPasskeys() ([]Passkey, error) {
	var out []Passkey
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Passkey](tx.Bucket(bPasskeys))
		return err
	})
	sortBy(out, func(p Passkey) time.Time { return p.Created })
	return out, err
}

// CountPasskeys returns how many passkeys are registered.
func (s *Store) CountPasskeys() (int, error) {
	var n int
	err := s.db.View(func(tx *bolt.Tx) error {
		n = tx.Bucket(bPasskeys).Stats().KeyN
		return nil
	})
	return n, err
}

// AddPasskey stores a new passkey.
func (s *Store) AddPasskey(p Passkey) error {
	if p.ID == "" || p.Name == "" || len(p.Credential) == 0 {
		return invalid("a passkey needs an id, a name and a credential")
	}
	if len(p.Name) > 64 {
		return invalid("passkey name is longer than 64 characters")
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bPasskeys)
		if b.Get([]byte(p.ID)) != nil {
			return exists("passkey", p.Name)
		}
		p.Created = s.now()
		return putJSON(b, []byte(p.ID), p)
	})
}

// UpdatePasskey applies fn to a passkey.
func (s *Store) UpdatePasskey(id string, fn func(*Passkey) error) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bPasskeys)
		p, found, err := getJSON[Passkey](b, id)
		if err != nil {
			return err
		}
		if !found {
			return notFound("passkey", id)
		}
		if err := fn(&p); err != nil {
			return err
		}
		if p.Name == "" || len(p.Name) > 64 {
			return invalid("passkey name must be 1 to 64 characters")
		}
		p.ID = id
		return putJSON(b, []byte(id), p)
	})
}

// DeletePasskey removes a passkey, unless it is the last one while
// password login is off.
func (s *Store) DeletePasskey(id string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bPasskeys)
		if b.Get([]byte(id)) == nil {
			return notFound("passkey", id)
		}
		o, err := getOwner(tx)
		if err != nil {
			return err
		}
		if !o.PasswordLogin && b.Stats().KeyN <= 1 {
			return ErrLastPasskey
		}
		return b.Delete([]byte(id))
	})
}
