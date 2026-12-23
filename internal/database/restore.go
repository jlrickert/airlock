package database

import (
	"context"
	"errors"
	"slices"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/archive"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/wire"
)

// Restore loads a backup, or part of it, into a database.
func (s *Service) Restore(ctx context.Context, who access.Principal, in wire.DatabaseRestore) (wire.JobStart, error) {
	sp := spec{kind: wire.JobRestore, event: EventRestore, from: in.Backup, to: in.To, dry: in.DryRun}
	out, err := s.restore(ctx, who, &sp, in)
	s.request(who, sp, out, err)
	return out, err
}

func (s *Service) restore(ctx context.Context, who access.Principal, sp *spec, in wire.DatabaseRestore) (_ wire.JobStart, err error) {
	var none wire.JobStart
	k, release, err := s.backups.open(in.Backup)
	if err != nil {
		return none, err
	}
	// The job holds the backup from when it starts, and lets it go when it
	// closes.
	started := false
	defer func() {
		if !started {
			release()
		}
	}()
	// An agent is held to the rules of the database the backup is of, as
	// they are today. To the owner a backup outlives its database.
	held := who
	var guard siphon.Guard
	if !isOwner(who) {
		reads, from, err := s.rulesOf(who, k)
		if errors.Is(err, access.ErrScope) || errors.Is(err, access.ErrNoDest) {
			return none, ErrNoBackup
		}
		if err != nil {
			return none, err
		}
		keeps, err := compileRules(from.Rules)
		if err != nil {
			return none, err
		}
		guard, held = keeps.guard(from.Ref().String()), reads
	}
	writes, to, err := s.writing(who, sp, in.To, in.CreateDatabase)
	if err != nil {
		return none, err
	}
	if err := recoverable(to, in.NoRecovery); err != nil {
		return none, err
	}
	if err := s.cfg.Programs.Check(ctx, engine.Kind(to.Server.Engine)); err != nil {
		return none, err
	}
	req := siphon.RestoreRequest{Dir: s.backups.data(k.ID), To: target(to), CreateDatabase: in.CreateDatabase,
		Selection: selection(in.DatabaseSelection), Force: in.Replace, Guard: guard}
	return s.start(ctx, who, writes.With(held.Valid), *sp, func(ctx context.Context) (*work, error) {
		c, err := s.client(to)
		if err != nil {
			return nil, err
		}
		j, err := c.PrepareRestore(ctx, req)
		if err != nil {
			return nil, missing(err, in.To)
		}
		w := &work{plan: planOf(sp.kind, k.ID, in.To, j.Steps, texts(who, j.Notices))}
		closers := []func(){release, func() { _ = j.Close() }}
		w.close = func() {
			for _, f := range slices.Backward(closers) {
				f()
			}
		}
		created := false
		for _, a := range j.Pending {
			if a.Kind == siphon.ActionCreateDatabase {
				created = true
				w.plan.First = append(w.plan.First, "create the destination database")
			}
		}
		var recover *siphon.BackupJob
		recovery := randomID("bak_", 6)
		if in.Replace && !in.NoRecovery && !created {
			if recover, err = s.recovery(ctx, c, to, k.manifest, recovery); err != nil {
				w.close()
				return nil, err
			}
			if recover != nil {
				closers = append(closers, func() { _ = recover.Close() })
				w.plan.First = append(w.plan.First, firstRecovery)
			}
		}
		started = true
		w.run = func(ctx context.Context, onEvent func(engine.Event)) (outcome, error) {
			var out outcome
			if recover != nil {
				var err error
				if out.recovery, _, err = s.keep(ctx, recovery, wire.BackupRecovery, to, who, recover, nil); err != nil {
					return out, err
				}
			}
			got, err := j.Run(ctx, onEvent)
			if got != nil {
				out.bytes, out.notices = got.Bytes, texts(who, got.Notices)
			}
			return out, err
		}
		return w, nil
	})
}

// recovery plans the backup of what restoring m would replace in to. It
// is nil when there is nothing of the same name.
func (s *Service) recovery(ctx context.Context, c *siphon.Client, to access.Database, m *archive.Manifest, id string) (*siphon.BackupJob, error) {
	got, err := c.Inspect(ctx, target(to))
	if err != nil {
		return nil, err
	}
	inv := got.Inventory
	var tables []string
	for _, t := range inv.Tables {
		if slices.ContainsFunc(m.Tables, func(o engine.Object) bool { return o.String() == t.String() }) {
			tables = append(tables, t.String())
		}
	}
	covers := func(kind engine.CoverKind) bool {
		return slices.ContainsFunc(m.Units, func(u archive.Unit) bool { return u.Covers.Kind == kind || u.Covers.Kind == engine.CoverAll })
	}
	var kinds []siphon.ObjectKind
	for _, k := range []struct {
		kind  siphon.ObjectKind
		cover engine.CoverKind
		n     int
	}{{siphon.KindViews, engine.CoverViews, len(inv.Views)}, {siphon.KindRoutines, engine.CoverRoutines, len(inv.Routines)},
		{siphon.KindEvents, engine.CoverEvents, len(inv.Events)}} {
		if k.n > 0 && covers(k.cover) {
			kinds = append(kinds, k.kind)
		}
	}
	var sel siphon.Selection
	switch {
	case len(tables) == 0 && len(kinds) == 0:
		return nil, nil
	case len(tables) == 0:
		sel = siphon.Only{Kinds: kinds}
	default:
		take := func(k siphon.ObjectKind) siphon.Include {
			if slices.Contains(kinds, k) {
				return siphon.IncludeYes
			}
			return siphon.IncludeNo
		}
		sel = siphon.Objects{Tables: tables, Views: take(siphon.KindViews), Routines: take(siphon.KindRoutines), Events: take(siphon.KindEvents)}
	}
	return c.PrepareBackup(ctx, siphon.BackupRequest{From: target(to), Dir: s.backups.data(id), Selection: sel,
		Read: engine.PerTable{ChunkRows: chunkRows}})
}
