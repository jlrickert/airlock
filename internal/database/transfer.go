package database

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// first is what a plan says when a recovery backup comes before it.
const firstRecovery = "back up what the destination would lose"

// recoverable refuses an agent that wants no recovery backup.
func recoverable(db access.Database, skip bool) error {
	if skip && db.Held {
		return refuse("only the owner may skip the recovery backup")
	}
	return nil
}

// writing checks that who may write to the database written name, and make
// it when it is missing and create is set.
func (s *Service) writing(who access.Principal, sp *spec, name string, create bool) (access.Principal, access.Database, error) {
	held, to, err := s.use(who, name, store.DBWrite)
	if err == nil && create {
		var makes access.Principal
		makes, _, err = s.use(who, name, store.DBCreate)
		held = held.With(makes.Valid)
	}
	sp.conn, sp.writes = to.Conn.Name, lockKey(to)
	return held, to, err
}

// lockKey is the same for one database however it was written: some
// MariaDB servers take Shop and shop for one.
func lockKey(db access.Database) string {
	name := db.Name
	if db.Server.Engine == store.EngineMariaDB {
		name = strings.ToLower(name)
	}
	return db.Server.ID + "/" + name
}

// missing says that the destination is not there in words that name it
// once: siphon's name the server by the whole of SERVER/DATABASE.
func missing(err error, to string) error {
	if errors.Is(err, siphon.ErrNoSuchDatabase) {
		return fmt.Errorf("%s: %w; ask for it to be created, or check the name", to, siphon.ErrNoSuchDatabase)
	}
	return err
}

// Transfer copies a database, or part of it, into another.
func (s *Service) Transfer(ctx context.Context, who access.Principal, in wire.DatabaseTransfer) (wire.JobStart, error) {
	sp := spec{kind: wire.JobTransfer, event: EventTransfer, from: in.From, to: in.To, dry: in.DryRun}
	out, err := s.transfer(ctx, who, &sp, in)
	s.request(who, sp, out, err)
	return out, err
}

func (s *Service) transfer(ctx context.Context, who access.Principal, sp *spec, in wire.DatabaseTransfer) (wire.JobStart, error) {
	var none wire.JobStart
	reads, from, err := s.use(who, in.From, store.DBRead)
	if err != nil {
		return none, err
	}
	writes, to, err := s.writing(who, sp, in.To, in.CreateDatabase)
	if err != nil {
		return none, err
	}
	if sp.reads = lockKey(from); sp.reads == lockKey(to) {
		return none, refuse("%s and %s are the same database", in.From, in.To)
	}
	if from.Server.Engine != to.Server.Engine {
		return none, refuse("%s is %s and %s is %s: a transfer is between databases of one engine",
			in.From, from.Server.Engine, in.To, to.Server.Engine)
	}
	if err := recoverable(from, in.NoRecovery); err != nil {
		return none, err
	}
	req := siphon.TransferRequest{From: target(from), To: siphon.ToDatabase{Target: target(to), CreateDatabase: in.CreateDatabase},
		Selection: selection(in.DatabaseSelection)}
	if req.Content, err = content(in.Content); err != nil {
		return none, err
	}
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
	req.Guard = keeps.guard(in.From)
	if err := s.cfg.Programs.Check(ctx, engine.Kind(from.Server.Engine)); err != nil {
		return none, err
	}
	recovery := ""
	if !in.NoRecovery {
		recovery = randomID("bak_", 6)
		req.RecoveryDir = s.backups.data(recovery)
	}
	held := reads.With(writes.Valid)
	return s.start(ctx, who, held, *sp, func(ctx context.Context) (*work, error) {
		c, err := s.client(from, to)
		if err != nil {
			return nil, err
		}
		j, err := c.PrepareTransfer(ctx, req)
		if err != nil {
			return nil, missing(err, in.To)
		}
		w := &work{plan: planOf(sp.kind, in.From, in.To, j.Steps, texts(who, j.Notices)), close: func() { _ = j.Close() }}
		for _, a := range j.Pending {
			if a.Kind == siphon.ActionCreateDatabase {
				w.plan.First = append(w.plan.First, "create the destination database")
			}
		}
		if j.Recovery != nil {
			w.plan.First = append(w.plan.First, firstRecovery)
		}
		w.run = func(ctx context.Context, onEvent func(engine.Event)) (out outcome, err error) {
			if j.Recovery != nil {
				if err := s.backups.begin(recovery, wire.BackupRecovery, to, who.Actor); err != nil {
					return out, err
				}
				var written, stop func()
				ctx, written, stop = s.backups.watch(ctx)
				defer stop()
				// The transfer's own first step comes after its recovery backup.
				events := onEvent
				onEvent = func(e engine.Event) {
					written()
					events(e)
				}
				defer func() {
					if s.backups.done(recovery) {
						out.recovery = recovery
					}
				}()
			}
			got, err := j.Run(ctx, onEvent)
			if got != nil {
				out.bytes, out.notices = got.Bytes, texts(who, got.Notices)
			}
			return out, roomError(ctx, err)
		}
		return w, nil
	})
}

// roomError is err, or why watch ended ctx.
func roomError(ctx context.Context, err error) error {
	if err != nil && errors.Is(context.Cause(ctx), ErrNoRoom) {
		return ErrNoRoom
	}
	return err
}
