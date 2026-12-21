package store

import (
	"time"

	bolt "go.etcd.io/bbolt"
)

var bBreakers = bucket("breakers")

// Breaker records that logins to a connection are stopped, usually after
// an authentication failure, so a bad credential is not retried.
type Breaker struct {
	Connection string    `json:"connection"`
	Reason     string    `json:"reason"`
	Tripped    time.Time `json:"tripped"`
	Until      time.Time `json:"until,omitzero"` // zero: until reset
}

// Open reports whether the breaker still blocks at now.
func (b *Breaker) Open(now time.Time) bool { return b.Until.IsZero() || now.Before(b.Until) }

// TripBreaker records a breaker for a connection. It reports whether the
// breaker was newly tripped (false if one was already open).
func (s *Store) TripBreaker(conn, reason string, d time.Duration) (Breaker, bool, error) {
	var b Breaker
	tripped := false
	err := s.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bBreakers)
		now := s.now()
		old, found, err := getJSON[Breaker](bk, conn)
		if err != nil {
			return err
		}
		if found && old.Open(now) {
			b = old
			return nil
		}
		b = Breaker{Connection: conn, Reason: reason, Tripped: now}
		if d > 0 {
			b.Until = now.Add(d)
		}
		tripped = true
		return putJSON(bk, []byte(conn), b)
	})
	return b, tripped, err
}

// OpenBreaker returns the breaker for a connection if it currently blocks.
func (s *Store) OpenBreaker(conn string) (Breaker, bool, error) {
	var b Breaker
	var found bool
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		b, found, err = getJSON[Breaker](tx.Bucket(bBreakers), conn)
		return err
	})
	if err != nil || !found || !b.Open(s.now()) {
		return Breaker{}, false, err
	}
	return b, true, nil
}

// ListBreakers returns breakers that currently block.
func (s *Store) ListBreakers() ([]Breaker, error) {
	var all []Breaker
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		all, err = listJSON[Breaker](tx.Bucket(bBreakers))
		return err
	})
	now := s.now()
	var out []Breaker
	for _, b := range all {
		if b.Open(now) {
			out = append(out, b)
		}
	}
	return out, err
}

// ResetBreaker clears a connection's breaker.
func (s *Store) ResetBreaker(conn string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket(bBreakers)
		if bk.Get([]byte(conn)) == nil {
			return notFound("breaker", conn)
		}
		return bk.Delete([]byte(conn))
	})
}
