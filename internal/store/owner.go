package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	keyOwner     = []byte("owner")
	bPasskeys    = []byte("passkeys")
	bWebSessions = []byte("web_sessions")
)

// Owner is the single owner's sign-in settings for the web GUI.
type Owner struct {
	// PasswordHash is an argon2id hash in PHC format; empty until set.
	PasswordHash string `json:"password_hash,omitempty"`
	// PasswordLogin allows signing in with the password. It can be off
	// only while at least one passkey exists.
	PasswordLogin bool `json:"password_login"`
	// TOTP is the authenticator secret, sealed under a key derived from
	// the password; nil when TOTP is off.
	TOTP *SealedSecret `json:"totp,omitempty"`
	// TOTPLastStep is the last accepted time step, so a code works once.
	TOTPLastStep int64 `json:"totp_last_step,omitempty"`
	// PasskeyUserID is the random WebAuthn user handle every passkey is
	// registered under; set with the first passkey.
	PasskeyUserID []byte    `json:"passkey_user_id,omitempty"`
	Updated       time.Time `json:"updated,omitzero"`
}

// SealedSecret is a secret encrypted under a password-derived key.
type SealedSecret struct {
	Salt       []byte `json:"salt"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// HasPassword reports whether a password is set.
func (o *Owner) HasPassword() bool { return o.PasswordHash != "" }

// ErrLastPasskey is returned when a change would leave no way to sign in.
var ErrLastPasskey = errors.New("password login is off; keep at least one passkey or turn password login on first")

// GetOwner returns the owner settings; a zero Owner with PasswordLogin set
// when none were stored.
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

// UpdateOwner applies fn to the owner settings. It refuses to turn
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

// WebSession is a signed-in browser.
type WebSession struct {
	ID        string    `json:"id"` // sha256 of the cookie, hex
	CSRF      string    `json:"csrf"`
	Method    string    `json:"method"` // password, password+totp, passkey
	Created   time.Time `json:"created"`
	LastSeen  time.Time `json:"last_seen"`
	ReauthAt  time.Time `json:"reauth_at"`
	Addr      string    `json:"addr"`
	UserAgent string    `json:"user_agent"`
}

// PutWebSession stores a session, replacing one with the same ID, and
// drops sessions not seen since before staleBefore.
func (s *Store) PutWebSession(ws WebSession, staleBefore time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bWebSessions)
		var stale [][]byte
		err := b.ForEach(func(k, v []byte) error {
			var old WebSession
			if json.Unmarshal(v, &old) != nil || old.LastSeen.Before(staleBefore) {
				stale = append(stale, append([]byte(nil), k...))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, k := range stale {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return putJSON(b, []byte(ws.ID), ws)
	})
}

// GetWebSession returns a session by ID.
func (s *Store) GetWebSession(id string) (WebSession, error) {
	var ws WebSession
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		ws, found, err = getJSON[WebSession](tx.Bucket(bWebSessions), id)
		if err == nil && !found {
			err = notFound("session", "")
		}
		return err
	})
	return ws, err
}

// ListWebSessions returns the sessions, newest first.
func (s *Store) ListWebSessions() ([]WebSession, error) {
	var out []WebSession
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[WebSession](tx.Bucket(bWebSessions))
		return err
	})
	sortBy(out, func(w WebSession) time.Time { return w.Created })
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, err
}

// DeleteWebSessions removes sessions: the given IDs, or with none given,
// every session except keep.
func (s *Store) DeleteWebSessions(keep string, ids ...string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bWebSessions)
		if len(ids) == 0 {
			_ = b.ForEach(func(k, _ []byte) error {
				if string(k) != keep {
					ids = append(ids, string(k))
				}
				return nil
			})
		}
		for _, id := range ids {
			if err := b.Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// sortBy sorts s by the time key, oldest first.
func sortBy[T any](s []T, key func(T) time.Time) {
	slices.SortStableFunc(s, func(a, b T) int { return key(a).Compare(key(b)) })
}
