package database

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/archive"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Backup backs a database up, or part of it, and keeps that.
func (s *Service) Backup(ctx context.Context, who access.Principal, in wire.DatabaseBackup) (wire.JobStart, error) {
	sp := spec{kind: wire.JobBackup, event: EventBackup, from: in.Database, dry: in.DryRun}
	out, err := s.backup(ctx, who, &sp, in)
	s.request(who, sp, out, err)
	return out, err
}

func (s *Service) backup(ctx context.Context, who access.Principal, sp *spec, in wire.DatabaseBackup) (wire.JobStart, error) {
	var none wire.JobStart
	held, from, err := s.use(who, in.Database, store.DBBackup)
	if err != nil {
		return none, err
	}
	sp.conn, sp.reads = from.Conn.Name, lockKey(from)
	id := randomID("bak_", 6)
	req := siphon.BackupRequest{From: target(from), Dir: s.backups.data(id), Selection: selection(in.DatabaseSelection)}
	if req.Rows, err = rows(from, in.DatabaseRows); err != nil {
		return none, err
	}
	if req.Read, err = reading(from, in.Snapshot); err != nil {
		return none, err
	}
	keeps, err := compileRules(from.Rules)
	if err != nil {
		return none, err
	}
	req.Guard = keeps.guard(in.Database)
	if err := s.cfg.Programs.Check(ctx, engine.Kind(from.Server.Engine)); err != nil {
		return none, err
	}
	if err := s.backups.room(); err != nil {
		return none, err
	}
	return s.start(ctx, who, held, *sp, func(ctx context.Context) (*work, error) {
		c, err := s.client(from)
		if err != nil {
			return nil, err
		}
		j, err := c.PrepareBackup(ctx, req)
		if err != nil {
			return nil, err
		}
		return &work{plan: planOf(sp.kind, in.Database, "", j.Steps, texts(who, j.Notices)), close: func() { _ = j.Close() },
			run: func(ctx context.Context, onEvent func(engine.Event)) (outcome, error) {
				kept, got, err := s.keep(ctx, id, wire.BackupKept, from, who, j, onEvent)
				out := outcome{backup: kept}
				if got != nil {
					out.bytes, out.notices = got.Bytes, texts(who, got.Notices)
				}
				return out, err
			}}, nil
	})
}

// keep runs a prepared backup into the directory begun under id, and
// returns the ID when it finished.
func (s *Service) keep(ctx context.Context, id, kind string, db access.Database, who access.Principal, j *siphon.BackupJob,
	onEvent func(engine.Event)) (string, *siphon.BackupResult, error) {
	if err := s.backups.begin(id, kind, db, who.Actor); err != nil {
		return "", nil, err
	}
	ctx, _, stop := s.backups.watch(ctx)
	defer stop()
	got, err := j.Run(ctx, onEvent)
	err = roomError(ctx, err)
	if !s.backups.done(id) {
		id = ""
	}
	return id, got, err
}

// kept is a finished backup.
type kept struct {
	about
	manifest *archive.Manifest
}

// get reads a finished backup.
func (b *backups) get(id string) (kept, error) {
	var k kept
	if !backupIDRe.MatchString(id) {
		return k, ErrNoBackup
	}
	raw, err := os.ReadFile(b.aboutPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return k, ErrNoBackup
	}
	if err != nil {
		return k, err
	}
	if err := json.Unmarshal(raw, &k.about); err != nil || k.ID != id {
		return k, fmt.Errorf("backup %s: its about.json cannot be read", id)
	}
	k.manifest, err = archive.ReadManifest(b.rt, b.data(id))
	if errors.Is(err, archive.ErrNotBackup) {
		return k, ErrNoBackup
	}
	return k, err
}

// open reads a finished backup and holds it until release.
func (b *backups) open(id string) (kept, func(), error) {
	b.hold(id)
	k, err := b.get(id)
	if err != nil {
		b.release(id)
		return k, nil, err
	}
	return k, sync.OnceFunc(func() { b.release(id) }), nil
}

// list returns the finished backups, newest first.
func (b *backups) list() ([]kept, error) {
	entries, err := os.ReadDir(b.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []kept
	for _, e := range entries {
		if k, err := b.get(e.Name()); err == nil {
			out = append(out, k)
		}
	}
	slices.SortFunc(out, func(x, y kept) int {
		if c := y.Created.Compare(x.Created); c != 0 {
			return c
		}
		return strings.Compare(x.ID, y.ID)
	})
	return out, nil
}

// remove deletes a finished backup nothing is reading.
func (b *backups) remove(id string) error {
	if _, err := b.get(id); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.busy[id] > 0 {
		return fmt.Errorf("%w: backup %s is in use", ErrBusy, id)
	}
	return os.RemoveAll(filepath.Join(b.dir, id))
}

// Backups lists the backups who may restore from, and to the owner how
// much room they take.
func (s *Service) Backups(who access.Principal) (wire.BackupList, error) {
	list, err := s.backups.list()
	if err != nil {
		return wire.BackupList{}, err
	}
	out := wire.BackupList{Backups: []wire.Backup{}}
	for _, k := range list {
		b, err := s.view(who, k)
		if err == nil {
			out.Backups = append(out.Backups, b)
		} else if !errors.Is(err, ErrNoBackup) {
			return wire.BackupList{}, err
		}
	}
	if isOwner(who) {
		out.Max = s.backups.max
		if out.Used, err = s.backups.used(); err != nil {
			return wire.BackupList{}, err
		}
	}
	return out, nil
}

// Kept returns one backup who may restore from.
func (s *Service) Kept(who access.Principal, id string) (wire.Backup, error) {
	k, err := s.backups.get(id)
	if err != nil {
		return wire.Backup{}, err
	}
	return s.view(who, k)
}

// view is a backup as who may see it, or ErrNoBackup.
func (s *Service) view(who access.Principal, k kept) (wire.Backup, error) {
	m := k.manifest
	out := wire.Backup{ID: k.ID, Kind: k.Kind, Database: store.DatabaseRef{Server: k.Server, Name: k.Database}.String(), Engine: string(m.Engine), Version: m.ServerVersion,
		By: k.By, ByKind: k.ByKind, Created: k.Created, Bytes: m.Bytes(), Size: m.Size(), Partial: m.Partial,
		Snapshot: m.Snapshot, WholeOnly: m.WholeOnly(), Tables: names(m.Tables)}
	if !isOwner(who) {
		out.By, out.ByKind = "", ""
	}
	for _, t := range m.Tables {
		if _, ok := m.Filters[t.String()]; ok {
			out.RowsFrom = append(out.RowsFrom, t.String())
		}
	}
	_, db, err := s.rulesOf(who, k)
	switch {
	case err == nil:
		out.Database = db.Ref().String()
	case isOwner(who) && errors.Is(err, ErrNoBackup):
		out.Gone = true
		return out, nil
	case errors.Is(err, access.ErrScope), errors.Is(err, access.ErrNoDest), errors.Is(err, ErrNoBackup):
		return out, ErrNoBackup
	default:
		return out, err
	}
	keeps, err := compileRules(db.Rules)
	if err != nil {
		return out, err
	}
	for _, t := range m.Tables {
		if why := keeps.keeps(t, m.Parents[t.String()]); why != "" {
			out.Withheld = append(out.Withheld, wire.WithheldTable{Name: t.String(), Why: why})
		}
	}
	return out, nil
}

// DeleteBackup deletes a backup. Only the owner may.
func (s *Service) DeleteBackup(who access.Principal, id string) error {
	k, err := s.backups.get(id)
	if err == nil && !isOwner(who) {
		err = refuse("only the owner deletes backups")
	}
	if err == nil {
		err = s.backups.remove(id)
	}
	s.audit(EventBackupDelete, who, access.Database{}, id, err, "database", k.Server+"/"+k.Database)
	return err
}

// rulesOf returns the database a backup was taken of as who may use it to
// restore: held to today's rules for that name on its server, whatever the
// server is called now, and whether or not the database is still there.
func (s *Service) rulesOf(who access.Principal, k kept) (access.Principal, access.Database, error) {
	all, err := s.cfg.Store.ListDatabaseServers()
	if err != nil {
		return who, access.Database{}, err
	}
	for _, d := range all {
		if d.ID == k.ServerID {
			return s.cfg.Access.Database(who, store.DatabaseRef{Server: d.Name, Name: k.Database}, store.DBBackup)
		}
	}
	return who, access.Database{}, ErrNoBackup
}
