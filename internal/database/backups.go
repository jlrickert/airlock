package database

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"

	"github.com/jlrickert/siphon/archive"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
)

// DefaultBackupsMax is how much room backups may take when nothing else
// is configured.
const DefaultBackupsMax = 20 << 30

// backups keeps backups in a directory of airlockd's own, one directory
// each: about.json, which says whose it is, and data, which siphon
// writes. One without a manifest in data is not finished.
type backups struct {
	dir string
	max int64
	rt  *toolkit.Runtime

	mu sync.Mutex
	// busy counts who is writing or reading each.
	busy map[string]int
}

// about is a backup's about.json: what its manifest does not know.
type about struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// ServerID is the ID of the server the database is on, which its name's
	// next holder does not have. Server is the name it had. The rules for
	// the database there are the backup's.
	ServerID string    `json:"server_id"`
	Server   string    `json:"server"`
	Database string    `json:"database"`
	By       string    `json:"by"`
	ByKind   string    `json:"by_kind"`
	Created  time.Time `json:"created"`
}

var backupIDRe = regexp.MustCompile(`^bak_[0-9a-f]{12}$`)

func randomID(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return prefix + hex.EncodeToString(b)
}

func (b *backups) data(id string) string      { return filepath.Join(b.dir, id, "data") }
func (b *backups) aboutPath(id string) string { return filepath.Join(b.dir, id, "about.json") }

// begin makes room for a new backup under id, which siphon then writes to
// data(id). Call done when that is over, however it went.
func (b *backups) begin(id, kind string, db access.Database, who audit.Actor) error {
	if err := b.room(); err != nil {
		return err
	}
	a := about{ID: id, Kind: kind, ServerID: db.Server.ID, Server: db.Server.Name, Database: db.Name,
		By: who.Name, ByKind: who.Kind, Created: time.Now().UTC()}
	raw, err := json.Marshal(a)
	if err != nil {
		return err
	}
	b.hold(id)
	if err = os.MkdirAll(b.dir, 0o700); err == nil {
		err = os.Mkdir(filepath.Join(b.dir, id), 0o700)
	}
	if err == nil {
		err = os.WriteFile(b.aboutPath(id), raw, 0o600)
	}
	if err != nil {
		b.done(id)
		return fmt.Errorf("making a backup: %w", err)
	}
	return nil
}

func (b *backups) hold(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busy == nil {
		b.busy = map[string]int{}
	}
	b.busy[id]++
}

func (b *backups) release(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busy[id]--; b.busy[id] <= 0 {
		delete(b.busy, id)
	}
}

// done ends begin, and removes what is not a finished backup.
func (b *backups) done(id string) (finished bool) {
	defer b.release(id)
	if _, err := archive.ReadManifest(b.rt, b.data(id)); !errors.Is(err, archive.ErrNotBackup) {
		return true
	}
	_ = os.RemoveAll(filepath.Join(b.dir, id))
	return false
}

// used is the room everything in the directory takes.
func (b *backups) used() (int64, error) {
	var total int64
	err := filepath.WalkDir(b.dir, func(_ string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) {
			return nil // nothing yet, or removed while looking
		}
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			if fi, err := d.Info(); err == nil {
				total += fi.Size()
			}
		}
		return nil
	})
	return total, err
}

func (b *backups) room() error {
	used, err := b.used()
	if err != nil {
		return err
	}
	if used >= b.max {
		return ErrNoRoom
	}
	return nil
}

// roomEvery is how often a backup that is being written is measured.
const roomEvery = 2 * time.Second

// watch returns a context that ends with ErrNoRoom when the backups
// outgrow their limit. Call written once the backup is, which ends the
// watch and not the context, and stop when done with both.
func (b *backups) watch(ctx context.Context) (_ context.Context, written, stop func()) {
	ctx, cancel := context.WithCancelCause(ctx)
	over := make(chan struct{})
	go func() {
		tick := time.NewTicker(roomEvery)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-over:
				return
			case <-tick.C:
				if used, err := b.used(); err == nil && used > b.max {
					cancel(ErrNoRoom)
				}
			}
		}
	}()
	return ctx, sync.OnceFunc(func() { close(over) }), func() { cancel(nil) }
}

// sweep removes what an airlockd that died left half written. Only what
// begin made is touched.
func (b *backups) sweep() (removed int) {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return 0
	}
	for _, e := range entries {
		id := e.Name()
		if !e.IsDir() || !backupIDRe.MatchString(id) {
			continue
		}
		if _, err := archive.ReadManifest(b.rt, b.data(id)); !errors.Is(err, archive.ErrNotBackup) {
			continue
		}
		if os.RemoveAll(filepath.Join(b.dir, id)) == nil {
			removed++
		}
	}
	return removed
}
