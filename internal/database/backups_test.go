package database

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jlrickert/siphon/archive"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// backup puts a finished backup of db with tables in place.
func (f *fixture) backup(t *testing.T, id string, db access.Database, tables ...string) {
	t.Helper()
	must(t, f.backups.begin(id, wire.BackupKept, db, f.owner.Actor))
	must(t, archive.Create(f.rt, f.backups.data(id)))
	m := &archive.Manifest{Format: archive.FormatVersion, Name: db.Ref().String(), CreatedAt: time.Now().UTC(), Engine: engine.PostgreSQL, Database: db.Name, Compression: archive.Zstd}
	w, err := archive.CreateUnit(f.rt, f.backups.data(id), 0, archive.Unit{Phase: "all", Covers: engine.Coverage{Kind: engine.CoverAll}}, m.Compression)
	must(t, err)
	_, err = w.Write([]byte("select 1;"))
	must(t, err)
	must(t, w.Close())
	m.Units = []archive.Unit{w.Entry()}
	for _, name := range tables {
		m.Tables = append(m.Tables, object(name))
	}
	must(t, archive.WriteManifest(f.rt, f.backups.data(id), m))
	if !f.backups.done(id) {
		t.Fatal("the backup is not finished")
	}
}

func TestBackups(t *testing.T) {
	f := newFixture(t)
	_, shop, err := f.use(f.owner, "db/shop", "")
	must(t, err)
	const id = "bak_00000000000a"
	f.backup(t, id, shop, "orders", "users")
	if fi, err := os.Stat(f.backups.dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("directory %v, %v", fi.Mode(), err)
	}

	// The owner sees it whole; an agent what it could restore, and only
	// with a grant to back the database up.
	own, err := f.Backups(f.owner)
	must(t, err)
	if len(own.Backups) != 1 || own.Used == 0 || own.Max != DefaultBackupsMax || own.Backups[0].Withheld != nil || !own.Backups[0].WholeOnly {
		t.Errorf("the owner sees %+v", own)
	}
	all := store.Scope{All: true}
	keeper := f.agent(t, "keeper", store.DatabaseGrant{Servers: all, Actions: []string{store.DBBackup}})
	reader := f.agent(t, "reader", store.DatabaseGrant{Servers: all, Actions: []string{store.DBRead}})
	seen, err := f.Backups(keeper)
	must(t, err)
	if len(seen.Backups) != 1 || seen.Used != 0 || len(seen.Backups[0].Withheld) != 1 || seen.Backups[0].Withheld[0] != (wire.WithheldTable{Name: "users", Why: keptPolicy}) {
		t.Errorf("the agent sees %+v", seen)
	}
	if seen, _ := f.Backups(reader); len(seen.Backups) != 0 {
		t.Errorf("without the grant: %+v", seen)
	}
	if _, err := f.Restore(t.Context(), reader, wire.DatabaseRestore{Backup: id, To: "db/shop"}); !errors.Is(err, ErrNoBackup) {
		t.Errorf("restoring it: %v", err)
	}
	if _, err := f.Backup(t.Context(), keeper, wire.DatabaseBackup{Database: "db/shop", Snapshot: true}); !errors.Is(err, ErrRequest) {
		t.Errorf("a snapshot around the denied table: %v", err)
	}
	if err := f.DeleteBackup(keeper, id); !errors.Is(err, ErrRequest) {
		t.Errorf("an agent deletes: %v", err)
	}

	// Today's grants decide, by the database's name.
	other := f.agent(t, "other", store.DatabaseGrant{Servers: all, Databases: []string{"crm"}, Actions: []string{store.DBBackup}})
	if seen, _ := f.Backups(other); len(seen.Backups) != 0 {
		t.Errorf("with a grant on another database: %+v", seen)
	}

	// A new server of the old name is not the one the backup is of.
	must(t, f.st.DeleteDatabaseServer("db"))
	_, err = f.st.CreateDatabaseServer(store.DatabaseServer{Name: "db", Connection: "web-1", Engine: store.EnginePostgreSQL, User: "app"})
	must(t, err)
	if seen, _ := f.Backups(keeper); len(seen.Backups) != 0 {
		t.Errorf("after the server was recorded again: %+v", seen)
	}
	if b, err := f.Kept(f.owner, id); err != nil || !b.Gone || b.Database != "db/shop" {
		t.Errorf("the owner sees %+v, %v", b, err)
	}

	// One in use stays.
	_, release, err := f.backups.open(id)
	must(t, err)
	if err := f.DeleteBackup(f.owner, id); !errors.Is(err, ErrBusy) {
		t.Errorf("deleted while in use: %v", err)
	}
	release()
	must(t, f.DeleteBackup(f.owner, id))
	if _, err := f.Kept(f.owner, id); !errors.Is(err, ErrNoBackup) {
		t.Errorf("after deleting: %v", err)
	}
	for _, bad := range []string{"", "..", "../airlock.db", "bak_", id + "/.."} {
		if _, err := f.backups.get(bad); !errors.Is(err, ErrNoBackup) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestBackupsRoomAndSweep(t *testing.T) {
	f := newFixture(t)
	_, shop, err := f.use(f.owner, "db/shop", "")
	must(t, err)
	f.backup(t, "bak_00000000000a", shop, "orders")
	// One an earlier airlockd left half written goes; anything else stays.
	must(t, f.backups.begin("bak_00000000000b", wire.BackupKept, shop, f.owner.Actor))
	must(t, os.Mkdir(filepath.Join(f.backups.dir, "mine"), 0o700))
	if n := f.backups.sweep(); n != 1 {
		t.Errorf("swept %d", n)
	}
	for name, there := range map[string]bool{"bak_00000000000a": true, "bak_00000000000b": false, "mine": true} {
		if _, err := os.Stat(filepath.Join(f.backups.dir, name)); (err == nil) != there {
			t.Errorf("%s: %v", name, err)
		}
	}
	f.backups.max = 1
	if err := f.backups.begin("bak_00000000000c", wire.BackupKept, shop, f.owner.Actor); !errors.Is(err, ErrNoRoom) {
		t.Errorf("past the limit: %v", err)
	}
	ctx, _, stop := f.backups.watch(t.Context())
	defer stop()
	select {
	case <-ctx.Done():
	case <-time.After(10 * roomEvery):
	}
	if err := roomError(ctx, ctx.Err()); !errors.Is(err, ErrNoRoom) {
		t.Errorf("a backup that outgrows the limit: %v", err)
	}
}
