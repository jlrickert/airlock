// Package store keeps airlock's state in a single bbolt file: scripts and
// their versions, groups, connections, credentials (sealed by the vault),
// tokens and breakers.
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

// Bucket names.
var (
	bMeta           = []byte("meta")
	bScripts        = []byte("scripts")
	bScriptVersions = []byte("script_versions")
	bGroups         = []byte("groups")
	bConnections    = []byte("connections")
	bCredentials    = []byte("credentials")
	bTokens         = []byte("tokens")
	bTokenHashes    = []byte("token_hashes")
	bBreakers       = []byte("breakers")
)

var allBuckets = [][]byte{bMeta, bScripts, bScriptVersions, bGroups, bConnections, bCredentials, bTokens, bTokenHashes, bBreakers,
	bPasskeys, bWebSessions}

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
)

// NameRe is the rule for group, connection, credential and token names.
var NameRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// Store is an open state file.
type Store struct {
	db  *bolt.DB
	now func() time.Time

	mu       sync.Mutex
	watchers map[int]chan struct{}
	nextID   int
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
		if v := meta.Get(keySchema); v != nil {
			var n int
			if err := json.Unmarshal(v, &n); err != nil {
				return fmt.Errorf("schema version: %w", err)
			}
			if n != SchemaVersion {
				return fmt.Errorf("state schema %d is not supported (want %d)", n, SchemaVersion)
			}
			return nil
		}
		return putJSON(meta, keySchema, SchemaVersion)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the file.
func (s *Store) Close() error { return s.db.Close() }

// Watch returns a channel that receives a value after any change to
// scripts, groups, connections or tokens. Signals coalesce: one pending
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
