package store

import (
	"encoding/json"
	"time"

	bolt "go.etcd.io/bbolt"
)

var bWebSessions = bucket("web_sessions")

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
