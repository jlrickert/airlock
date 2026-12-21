package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/passwd"
)

var keyOwner = []byte("owner")

// Owner is how the single owner signs in to the web GUI.
type Owner struct {
	// PasswordHash is an argon2id hash in PHC format; empty until set.
	PasswordHash string `json:"password_hash,omitempty"`
	// PasswordLogin allows signing in with the password. It can be off
	// only while at least one passkey exists.
	PasswordLogin bool `json:"password_login"`
	// TOTP is the authenticator secret, sealed under a key derived from
	// the password; nil when TOTP is off.
	TOTP *passwd.Sealed `json:"totp,omitempty"`
	// TOTPLastStep is the last accepted time step, so a code works once.
	TOTPLastStep int64 `json:"totp_last_step,omitempty"`
	// PasskeyUserID is the random WebAuthn user handle every passkey is
	// registered under; set with the first passkey.
	PasskeyUserID []byte    `json:"passkey_user_id,omitempty"`
	Updated       time.Time `json:"updated,omitzero"`
}

// HasPassword reports whether a password is set.
func (o *Owner) HasPassword() bool { return o.PasswordHash != "" }

// ErrLastPasskey is returned when a change would leave no way to sign in.
var ErrLastPasskey = errors.New("password login is off; keep at least one passkey or turn password login on first")

// GetOwner returns how the owner signs in; a zero Owner with PasswordLogin
// set when nothing was stored.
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
		return Owner{PasswordLogin: true}, nil
	}
	var o Owner
	if err := json.Unmarshal(data, &o); err != nil {
		return o, fmt.Errorf("decode owner: %w", err)
	}
	return o, nil
}

// UpdateOwner applies fn to how the owner signs in. It refuses to turn
// password login off without a passkey.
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
		if !o.PasswordLogin && tx.Bucket(bPasskeys).Stats().KeyN == 0 {
			return ErrLastPasskey
		}
		o.Updated = s.now()
		return putJSON(tx.Bucket(bMeta), keyOwner, o)
	})
	return o, err
}

// ResetFactors removes passkeys and TOTP, turns password login back on and
// ends every web session. The password is kept.
func (s *Store) ResetFactors() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		o, err := getOwner(tx)
		if err != nil {
			return err
		}
		o.TOTP, o.TOTPLastStep, o.PasswordLogin, o.Updated = nil, 0, true, s.now()
		for _, b := range [][]byte{bPasskeys, bWebSessions} {
			if err := tx.DeleteBucket(b); err != nil {
				return err
			}
			if _, err := tx.CreateBucket(b); err != nil {
				return err
			}
		}
		return putJSON(tx.Bucket(bMeta), keyOwner, o)
	})
}

// sortBy sorts s by the time key, oldest first.
func sortBy[T any](s []T, key func(T) time.Time) {
	slices.SortStableFunc(s, func(a, b T) int { return key(a).Compare(key(b)) })
}
