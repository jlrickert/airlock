package database

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"
	"github.com/jlrickert/siphon/engine/mariadb"
	"github.com/jlrickert/siphon/engine/postgres"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Audit records: Target is the server's connection, Subject the server or
// the database.
const (
	EventTest     = "database_test"
	EventList     = "database_list"
	EventCreate   = "database_create"
	EventDrop     = "database_drop"
	EventInspect  = "database_inspect"
	EventTransfer = "database_transfer"
	EventBackup   = "database_backup"
	EventRestore  = "database_restore"
	// EventJobStop is somebody ending a job, EventJobEnd its end however it
	// came.
	EventJobStop      = "database_job_stop"
	EventJobEnd       = "database_job_end"
	EventBackupDelete = "database_backup_delete"
)

// lookTime bounds what only looks at a database.
const lookTime = time.Minute

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Vault     *vault.State
	Transport transport.Dialer
	// Access decides who may do what with which tables.
	Access *access.Authority
	Audit  *audit.Log
	Log    *slog.Logger
	// Live lists the jobs, and ends them when their token is revoked.
	Live *live.Registry
	// Programs are the client programs on the airlockd host.
	Programs Programs
	// BackupsDir is where backups are kept, and BackupsMax how many bytes
	// they may take (DefaultBackupsMax).
	BackupsDir string
	BackupsMax int64
	// MaxJobs is how many jobs run at once, and JobTime how long one may
	// (DefaultJobs, DefaultJobTime).
	MaxJobs int
	JobTime time.Duration
}

// Service works on the databases.
type Service struct {
	cfg Config
	rt  *toolkit.Runtime
	// home is the empty directory the client programs take for their
	// user's.
	home string

	jobs    jobs
	backups backups
}

// New returns a Service, and clears away backups an earlier airlockd left
// unfinished. Close it, after the live registry.
func New(cfg Config) (*Service, error) {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	home, err := os.MkdirTemp(socketRoot(), "airlock-home-")
	if err != nil {
		return nil, err
	}
	rt, err := newRuntime(home)
	if err != nil {
		_ = os.RemoveAll(home)
		return nil, err
	}
	if cfg.BackupsMax <= 0 {
		cfg.BackupsMax = DefaultBackupsMax
	}
	if cfg.MaxJobs <= 0 {
		cfg.MaxJobs = DefaultJobs
	}
	if cfg.JobTime <= 0 {
		cfg.JobTime = DefaultJobTime
	}
	s := &Service{cfg: cfg, rt: rt, home: home, backups: backups{dir: cfg.BackupsDir, max: cfg.BackupsMax, rt: rt}}
	if n := s.backups.sweep(); n > 0 {
		cfg.Log.Info("removed unfinished database backups", "count", n)
	}
	return s, nil
}

// Close removes what the service keeps in the temporary directory.
func (s *Service) Close() { _ = os.RemoveAll(s.home) }

// client is siphon, for one operation on dbs.
func (s *Service) client(dbs ...access.Database) (*siphon.Client, error) {
	c := &connector{store: s.cfg.Store, vault: s.cfg.Vault, dial: s.cfg.Transport, dbs: map[string]access.Database{}}
	for _, db := range dbs {
		c.dbs[db.Ref().String()] = db
	}
	return siphon.New(siphon.Options{Runtime: s.rt, Engines: []engine.Engine{postgres.New(), mariadb.New()},
		Connector: c, LookPath: s.cfg.Programs.Look})
}

func (s *Service) audit(typ string, who access.Principal, db access.Database, name string, err error, attrs ...any) {
	s.cfg.Audit.Record(audit.Event{Type: typ, Actor: who.Actor, Target: db.Conn.Name, Subject: name, Err: err, Attrs: attrs})
}

// use checks that who may do action with the database written name, or
// the server alone.
func (s *Service) use(who access.Principal, name, action string) (access.Principal, access.Database, error) {
	ref, err := store.ParseDatabaseRef(name)
	if err != nil {
		return who, access.Database{}, refuse("%q is not a database: write SERVER/DATABASE", name)
	}
	return s.cfg.Access.Database(who, ref, action)
}

// Test logs in to a server for the owner and reports its version.
func (s *Service) Test(ctx context.Context, who access.Principal, name string) (wire.DatabaseTest, error) {
	who, db, err := s.cfg.Access.Database(who, store.DatabaseRef{Server: name}, "")
	if err == nil && db.Held {
		err = errors.New("only the owner tests a login")
	}
	var out wire.DatabaseTest
	if err == nil {
		out, err = s.test(ctx, db)
	}
	s.audit(EventTest, who, db, name, err)
	return out, err
}

func (s *Service) test(ctx context.Context, db access.Database) (wire.DatabaseTest, error) {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	c, err := s.client(db)
	if err != nil {
		return wire.DatabaseTest{}, err
	}
	got, err := c.Ping(ctx, target(db))
	if err != nil {
		return wire.DatabaseTest{}, err
	}
	return wire.DatabaseTest{Server: db.Server.Name, Engine: db.Server.Engine, Version: got.Version, Took: got.Elapsed}, nil
}

// List lists the databases on a server. An agent is told only of those its
// token may do something with.
func (s *Service) List(ctx context.Context, who access.Principal, server string) (wire.ServerDatabases, error) {
	who, db, err := s.cfg.Access.Database(who, store.DatabaseRef{Server: server}, "")
	var out wire.ServerDatabases
	if err == nil {
		out, err = s.list(ctx, db)
	}
	s.audit(EventList, who, db, server, err)
	return out, err
}

func (s *Service) list(ctx context.Context, server access.Database) (wire.ServerDatabases, error) {
	var none wire.ServerDatabases
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	c, err := s.client(server)
	if err != nil {
		return none, err
	}
	got, err := c.Inspect(ctx, target(server))
	if err != nil {
		return none, err
	}
	out := wire.ServerDatabases{Server: server.Server.Name, Engine: server.Server.Engine, Version: got.Version,
		Databases: []wire.ServerDatabase{}}
	for _, d := range got.Databases {
		// One whose name airlock would refuse cannot be used through it.
		if store.CheckDatabaseName(server.Server.Engine, d.Name) != nil {
			continue
		}
		row := wire.ServerDatabase{Name: d.Name, Bytes: d.Size}
		if server.Held {
			db := server.On(d.Name)
			if !db.Access.Sees() {
				continue
			}
			row.Actions, row.Limited = Offers(server.Server, db.Access), db.Access.Limited()
		}
		out.Databases = append(out.Databases, row)
	}
	return out, nil
}

// Offers are the actions an agent may do with a database that is there.
func Offers(server store.DatabaseServer, acc store.DatabaseAccess) []string {
	out := []string{}
	for _, a := range store.DBActions() {
		if a != store.DBCreate && acc.Refuses(a) == "" && (!server.ReadOnly || a == store.DBRead || a == store.DBBackup) {
			out = append(out, a)
		}
	}
	return out
}

// Create makes an empty database.
func (s *Service) Create(ctx context.Context, who access.Principal, name string) error {
	who, db, err := s.use(who, name, store.DBCreate)
	if err == nil {
		err = s.create(ctx, who, db)
	}
	s.audit(EventCreate, who, db, name, err)
	return err
}

func (s *Service) create(ctx context.Context, held access.Principal, db access.Database) error {
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	c, err := s.client(db)
	if err != nil {
		return err
	}
	if err := held.Check(); err != nil {
		return err
	}
	return c.CreateDatabase(ctx, target(db))
}

// Inspect lists what a database holds. An agent is told of a table it may
// not take only that it is there.
func (s *Service) Inspect(ctx context.Context, who access.Principal, name string) (wire.DatabaseContents, error) {
	who, db, err := s.use(who, name, "")
	var out wire.DatabaseContents
	if err == nil {
		out, err = s.inspect(ctx, db)
	}
	s.audit(EventInspect, who, db, name, err)
	return out, err
}

func (s *Service) inspect(ctx context.Context, db access.Database) (wire.DatabaseContents, error) {
	var none wire.DatabaseContents
	ctx, cancel := context.WithTimeout(ctx, lookTime)
	defer cancel()
	c, err := s.client(db)
	if err != nil {
		return none, err
	}
	got, err := c.Inspect(ctx, target(db))
	if err != nil {
		return none, err
	}
	keeps, err := seen(db)
	if err != nil {
		return none, err
	}
	inv := got.Inventory
	out := wire.DatabaseContents{Database: db.Ref().String(), Engine: db.Server.Engine, Version: got.Version,
		Tables: make([]wire.DatabaseTable, 0, len(inv.Tables)),
		Views:  names(inv.Views), Events: names(inv.Events)}
	for _, r := range inv.Routines {
		out.Routines = append(out.Routines, r.String())
	}
	for _, t := range inv.Tables {
		row := wire.DatabaseTable{Name: t.String(), Withheld: keeps(t), PartOf: names(t.Parents)}
		if row.Withheld == "" || !db.Held {
			row.Rows, row.Bytes, row.PrimaryKey = t.Rows, t.Bytes, t.PrimaryKey
			for _, col := range t.Columns {
				row.Columns = append(row.Columns, wire.DatabaseColumn{Name: col.Name, Type: col.Type})
			}
		}
		out.Tables = append(out.Tables, row)
	}
	return out, nil
}

// seen returns why each table is kept back, for showing. For an agent it
// is kept back when no action it has may take it; the owner is shown what
// policies keep from agents.
func seen(db access.Database) (func(engine.Table) string, error) {
	var all []rules
	if !db.Held {
		r, err := compileRules(store.TableRules{All: true, Policy: db.Denied()})
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	for _, a := range db.Access.Actions {
		r, err := compileRules(a)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return func(t engine.Table) string {
		why := keptOutside
		for _, r := range all {
			if why = r.keeps(t.Object, t.Parents); why != keptOutside {
				// Free to one action, or denied to every one.
				return why
			}
		}
		return why
	}, nil
}

func names(objects []engine.Object) []string {
	var out []string
	for _, o := range objects {
		out = append(out, o.String())
	}
	return out
}
