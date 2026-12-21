package store

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	bolt "go.etcd.io/bbolt"
)

// OpenReadOnly opens an existing state file, or a backup of one, for
// reading only. It takes a shared lock, so it waits for a daemon that
// holds the file; read a running daemon's state through its admin socket
// instead. Changes through the returned Store fail.
func OpenReadOnly(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("open state %s: %w", path, err)
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: 2 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("open state %s: %w", path, err)
	}
	return &Store{db: db, now: func() time.Time { return time.Now().UTC() }, watchers: map[int]chan struct{}{}}, nil
}

// Backup writes a consistent copy of the whole state file to w, as of
// one moment, while other reads and writes go on. Secrets in it stay
// encrypted under the vault key. size, if not nil, learns the copy's
// length before any of it is written.
func (s *Store) Backup(w io.Writer, size func(int64)) (int64, error) {
	var n int64
	err := s.db.View(func(tx *bolt.Tx) error {
		if size != nil {
			size(tx.Size())
		}
		var err error
		n, err = tx.WriteTo(w)
		return err
	})
	return n, err
}

// Check confirms the file is a complete airlock state: as long as its
// header says, every page consistent, every bucket, a supported schema and
// an initialized vault. A damaged file is an error, never a crash.
func (s *Store) Check() (err error) {
	// The file is memory-mapped: a page past a cut-off end is a fault, not
	// a read error. The size check below catches a cut file first; this
	// catches anything else.
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: the file is damaged: %v", ErrInvalid, r)
		}
	}()
	fi, err := os.Stat(s.db.Path())
	if err != nil {
		return err
	}
	return s.db.View(func(tx *bolt.Tx) error {
		if want := tx.Size(); fi.Size() < want {
			return fmt.Errorf("%w: the file is %d bytes but should be %d: it was cut short", ErrInvalid, fi.Size(), want)
		}
		for err := range tx.Check() {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		for _, b := range allBuckets {
			if tx.Bucket(b) == nil {
				return fmt.Errorf("%w: bucket %s is missing", ErrInvalid, b)
			}
		}
		meta := tx.Bucket(bMeta)
		if err := checkSchema(meta); err != nil {
			return fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		if meta.Get(keyVault) == nil {
			return fmt.Errorf("%w: the vault is not initialized", ErrInvalid)
		}
		return nil
	})
}
