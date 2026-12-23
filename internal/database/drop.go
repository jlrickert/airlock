package database

import (
	"context"

	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/siphon"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// stepDrop is the last step of a drop.
const stepDrop = "drop the database"

// Drop drops a database, once a backup of all it holds is kept.
func (s *Service) Drop(ctx context.Context, who access.Principal, in wire.DatabaseDrop) (wire.JobStart, error) {
	sp := spec{kind: wire.JobDrop, event: EventDrop, to: in.Database, dry: in.DryRun}
	out, err := s.dropping(ctx, who, &sp, in)
	s.request(who, sp, out, err)
	return out, err
}

func (s *Service) dropping(ctx context.Context, who access.Principal, sp *spec, in wire.DatabaseDrop) (wire.JobStart, error) {
	var none wire.JobStart
	held, db, err := s.use(who, in.Database, store.DBDrop)
	if err != nil {
		return none, err
	}
	sp.conn, sp.writes = db.Conn.Name, lockKey(db)
	if err := recoverable(db, in.NoRecovery); err != nil {
		return none, err
	}
	if !in.NoRecovery {
		if err := s.cfg.Programs.Check(ctx, engine.Kind(db.Server.Engine)); err != nil {
			return none, err
		}
		if err := s.backups.room(); err != nil {
			return none, err
		}
	}
	return s.start(ctx, who, held, *sp, func(ctx context.Context) (*work, error) {
		c, err := s.client(db)
		if err != nil {
			return nil, err
		}
		// A server lists what is there; a database it does not is not.
		if err := s.there(ctx, c, db); err != nil {
			return nil, err
		}
		w := &work{plan: wire.JobPlan{Kind: sp.kind, To: in.Database, Steps: []string{stepDrop}}, close: func() {}}
		id := randomID("bak_", 6)
		var recover *siphon.BackupJob
		if !in.NoRecovery {
			recover, err = c.PrepareBackup(ctx, siphon.BackupRequest{From: target(db), Dir: s.backups.data(id), Read: engine.Snapshot{}})
			if err != nil {
				return nil, err
			}
			w.close = func() { _ = recover.Close() }
			w.plan = planOf(sp.kind, "", in.Database, recover.Steps, texts(who, recover.Notices))
			w.plan.Steps = append(w.plan.Steps, stepDrop)
			w.plan.First = []string{"back up everything it holds"}
		}
		w.run = func(ctx context.Context, onEvent func(engine.Event)) (outcome, error) {
			var out outcome
			if recover != nil {
				got, res, err := s.keep(ctx, id, wire.BackupRecovery, db, who, recover, onEvent)
				out.recovery = got
				if res != nil {
					out.bytes, out.notices = res.Bytes, texts(who, res.Notices)
				}
				// The backup's sessions would keep the server from dropping it.
				if closed := recover.Close(); err == nil {
					err = closed
				}
				if err != nil {
					return out, err
				}
			}
			// Copying took a while: ask again before what cannot be undone.
			if err := held.Check(); err != nil {
				return out, err
			}
			return out, c.DropDatabase(ctx, target(db))
		}
		return w, nil
	})
}

// there is siphon.ErrNoSuchDatabase when the server has no such database.
func (s *Service) there(ctx context.Context, c *siphon.Client, db access.Database) error {
	server := db
	server.Name = ""
	t := target(server)
	t.Name = db.Ref().String() // the connector's name for this operation
	got, err := c.Inspect(ctx, t)
	if err != nil {
		return err
	}
	for _, d := range got.Databases {
		if d.Name == db.Name {
			return nil
		}
	}
	return siphon.ErrNoSuchDatabase
}
