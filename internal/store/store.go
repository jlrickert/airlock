// Package store keeps airlock's state in a single bbolt file, and holds
// the types that state is made of: scripts and their versions,
// connections with their secrets and services, database servers and the
// policies on their databases, credentials (sealed by the vault), tokens,
// SSH keys and certificates, breakers, and the owner's sign-in factors,
// switches and settings.
//
// Each kind of record has its own file, with the rules a record must meet
// checked inside the transaction that writes it.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/vault"
)

// allBuckets are the top-level buckets, each declared with bucket beside
// the records it holds. Open creates them and Check expects them.
var allBuckets [][]byte

// bucket names a top-level bucket.
func bucket(name string) []byte {
	b := []byte(name)
	allBuckets = append(allBuckets, b)
	return b
}

// bMeta holds single records by key: the schema version, the vault
// header, and what the owner has set.
var bMeta = bucket("meta")

// SchemaVersion is the layout version written to meta.
const SchemaVersion = 1

var (
	keySchema = []byte("schema")
	keyVault  = []byte("vault")
)

// Errors returned by the store. Check with errors.Is.
var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
	ErrInUse    = errors.New("in use")
	ErrInvalid  = errors.New("invalid")
	// ErrStale is an edit that started from a version someone has since
	// replaced.
	ErrStale = errors.New("changed since the edit began")
)

// NameRe is the rule for connection, credential and token names.
var NameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// Store is an open state file.
type Store struct {
	db  *bolt.DB
	now func() time.Time

	mu       sync.Mutex
	watchers map[int]chan struct{}
	nextID   int
	tokenUse map[string]TokenUse // see tokenuse.go
}

// Open opens or creates the state file with mode 0600.
func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open state %s: %w", path, err)
	}
	s := &Store{db: db, now: func() time.Time { return time.Now().UTC() }, watchers: map[int]chan struct{}{}}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range allBuckets {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		meta := tx.Bucket(bMeta)
		if meta.Get(keySchema) != nil {
			if err := checkSchema(meta); err != nil {
				return err
			}
		}
		return putJSON(meta, keySchema, SchemaVersion)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// checkSchema reports whether the file's layout is the one this build
// reads.
func checkSchema(meta *bolt.Bucket) error {
	var n int
	if err := json.Unmarshal(meta.Get(keySchema), &n); err != nil {
		return fmt.Errorf("schema version: %w", err)
	}
	if n != SchemaVersion {
		return fmt.Errorf("state schema %d is not supported (want %d)", n, SchemaVersion)
	}
	return nil
}

// Close closes the file.
func (s *Store) Close() error { return s.db.Close() }

// Watch returns a channel that receives a value after any change to what
// decides who may do what: scripts, connections, database servers, policies, tokens, SSH keys, revoked
// certificates and the owner's switches. Credentials, secrets, settings
// and how the owner signs in do not signal. Signals coalesce: one pending
// value stands for any number of changes. Call cancel when done.
func (s *Store) Watch() (<-chan struct{}, func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID
	s.nextID++
	ch := make(chan struct{}, 1)
	s.watchers[id] = ch
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.watchers, id)
	}
}

func (s *Store) notify() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ch := range s.watchers {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// update runs fn in a write transaction and notifies watchers on success.
// It is for the changes Watch promises; the rest use db.Update.
func (s *Store) update(fn func(tx *bolt.Tx) error) error {
	if err := s.db.Update(fn); err != nil {
		return err
	}
	s.notify()
	return nil
}

// VaultHeader returns the stored vault header, or nil if the vault was
// never initialized.
func (s *Store) VaultHeader() (*vault.Header, error) {
	var h *vault.Header
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bMeta).Get(keyVault)
		if v == nil {
			return nil
		}
		h = new(vault.Header)
		return json.Unmarshal(v, h)
	})
	return h, err
}

// InitVault stores the header of a new vault. It refuses to replace an
// existing one; use RekeyVault for that.
func (s *Store) InitVault(h *vault.Header) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bMeta)
		if meta.Get(keyVault) != nil {
			return fmt.Errorf("vault: %w", ErrExists)
		}
		return putJSON(meta, keyVault, h)
	})
}

// RekeyVault replaces the header with one that wraps the same data key.
func (s *Store) RekeyVault(h *vault.Header) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(bMeta)
		if meta.Get(keyVault) == nil {
			return fmt.Errorf("vault: %w", ErrNotFound)
		}
		return putJSON(meta, keyVault, h)
	})
}

func putJSON(b *bolt.Bucket, key []byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, data)
}

func getJSON[T any](b *bolt.Bucket, key string) (T, bool, error) {
	var v T
	data := b.Get([]byte(key))
	if data == nil {
		return v, false, nil
	}
	if err := json.Unmarshal(data, &v); err != nil {
		return v, true, fmt.Errorf("decode %s: %w", key, err)
	}
	return v, true, nil
}

func listJSON[T any](b *bolt.Bucket) ([]T, error) {
	var out []T
	err := b.ForEach(func(k, data []byte) error {
		if data == nil {
			return nil // nested bucket
		}
		var v T
		if err := json.Unmarshal(data, &v); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		out = append(out, v)
		return nil
	})
	return out, err
}

func notFound(kind, name string) error { return fmt.Errorf("%s %q: %w", kind, name, ErrNotFound) }
func exists(kind, name string) error   { return fmt.Errorf("%s %q: %w", kind, name, ErrExists) }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

func checkName(kind, name string) error {
	if !NameRe.MatchString(name) {
		return invalid("%s name %q must match %s", kind, name, NameRe)
	}
	return nil
}
