package store

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

var keyOwner = []byte("owner")

// Owner is how the single owner signs in to the web GUI.
type Owner struct {
	// PasswordHash is an argon2id hash in PHC format; empty until set.
	PasswordHash string    `json:"password_hash,omitempty"`
	Updated      time.Time `json:"updated,omitzero"`
}

// HasPassword reports whether a password is set.
func (o *Owner) HasPassword() bool { return o.PasswordHash != "" }

// GetOwner returns how the owner signs in; a zero Owner
// when nothing was stored.
func (s *Store) GetOwner() (Owner, error) {
	var o Owner
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		o, err = getOwner(tx)
		return err
	})
	return o, err
}

func getOwner(tx *bolt.Tx) (Owner, error) {
	data := tx.Bucket(bMeta).Get(keyOwner)
	if data == nil {
		return Owner{}, nil
	}
	var o Owner
	if err := json.Unmarshal(data, &o); err != nil {
		return o, fmt.Errorf("decode owner: %w", err)
	}
	return o, nil
}

// UpdateOwner applies fn to how the owner signs in.
func (s *Store) UpdateOwner(fn func(*Owner) error) (Owner, error) {
	var o Owner
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		if o, err = getOwner(tx); err != nil {
			return err
		}
		if err := fn(&o); err != nil {
			return err
		}
		o.Updated = s.now()
		return putJSON(tx.Bucket(bMeta), keyOwner, o)
	})
	return o, err
}

// sortBy sorts s by the time key, oldest first.
func sortBy[T any](s []T, key func(T) time.Time) {
	slices.SortStableFunc(s, func(a, b T) int { return key(a).Compare(key(b)) })
}
