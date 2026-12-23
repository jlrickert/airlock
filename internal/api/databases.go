package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// asOwner is the caller as package database takes them. A job an owner
// starts does not end with their session.
func asOwner(r *http.Request) access.Principal { return access.Principal{Actor: who(r)} }

func (s *Server) listDatabaseServers(w http.ResponseWriter, _ *http.Request) error {
	list, err := s.Owner.Store.ListDatabaseServers()
	if err != nil {
		return err
	}
	return ok(w, nonNil(list))
}

func (s *Server) createDatabaseServer(w http.ResponseWriter, r *http.Request) error {
	var in wire.DatabaseServerCreate
	if err := decode(r, &in); err != nil {
		return err
	}
	password := []byte(in.Password)
	defer clear(password)
	d, err := s.Owner.CreateDatabaseServer(who(r), in.DatabaseServer, password)
	if err != nil {
		return err
	}
	return created(w, d)
}

func (s *Server) getDatabaseServer(w http.ResponseWriter, r *http.Request) error {
	d, err := s.Owner.Store.GetDatabaseServer(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, d)
}

func (s *Server) updateDatabaseServer(w http.ResponseWriter, r *http.Request) error {
	var in store.DatabaseServer
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("database servers cannot be renamed")
	}
	d, err := s.Owner.UpdateDatabaseServer(who(r), name, func(d *store.DatabaseServer) error {
		*d = in
		d.Name = name
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, d)
}

func (s *Server) deleteDatabaseServer(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteDatabaseServer(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) setDatabasePassword(w http.ResponseWriter, r *http.Request) error {
	var in wire.DatabasePassword
	if err := decode(r, &in); err != nil {
		return err
	}
	password := []byte(in.Password)
	defer clear(password)
	d, err := s.Owner.SetDatabasePassword(who(r), r.PathValue("name"), password)
	if err != nil {
		return err
	}
	return ok(w, d)
}

func (s *Server) listDatabasePolicies(w http.ResponseWriter, _ *http.Request) error {
	list, err := s.Owner.Store.ListDatabasePolicies()
	if err != nil {
		return err
	}
	return ok(w, nonNil(list))
}

func (s *Server) createDatabasePolicy(w http.ResponseWriter, r *http.Request) error {
	var in store.DatabasePolicy
	if err := decode(r, &in); err != nil {
		return err
	}
	p, err := s.Owner.CreateDatabasePolicy(who(r), in)
	if err != nil {
		return err
	}
	return created(w, p)
}

func (s *Server) getDatabasePolicy(w http.ResponseWriter, r *http.Request) error {
	p, err := s.Owner.Store.GetDatabasePolicy(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, p)
}

func (s *Server) updateDatabasePolicy(w http.ResponseWriter, r *http.Request) error {
	var in store.DatabasePolicy
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("policies cannot be renamed")
	}
	p, err := s.Owner.UpdateDatabasePolicy(who(r), name, func(p *store.DatabasePolicy) error {
		*p = in
		p.Name = name
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, p)
}

func (s *Server) deleteDatabasePolicy(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteDatabasePolicy(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

// databaseServerRules and databaseRules answer who may do what with a
// server's databases, or with one, which ?database=SERVER/DATABASE names:
// a database's name may hold a slash.
func (s *Server) databaseServerRules(w http.ResponseWriter, r *http.Request) error {
	return s.rules(w, store.DatabaseRef{Server: r.PathValue("name")})
}

func (s *Server) databaseRules(w http.ResponseWriter, r *http.Request) error {
	ref, err := store.ParseDatabaseRef(r.URL.Query().Get("database"))
	if err != nil {
		return err
	}
	return s.rules(w, ref)
}

func (s *Server) rules(w http.ResponseWriter, ref store.DatabaseRef) error {
	out, err := s.Owner.DatabaseRules(ref)
	if err != nil {
		return err
	}
	return ok(w, out)
}

// onDatabaseServer checks that databases are on and that the server is
// recorded, for a request to it.
func (s *Server) onDatabaseServer(name string) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	_, err := s.Owner.Store.GetDatabaseServer(name)
	return err
}

func (s *Server) testDatabaseServer(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if err := s.onDatabaseServer(name); err != nil {
		return err
	}
	out, err := s.Owner.Databases.Test(r.Context(), asOwner(r), name)
	if err != nil {
		return err
	}
	return ok(w, out)
}

func (s *Server) listDatabases(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	if err := s.onDatabaseServer(name); err != nil {
		return err
	}
	out, err := s.Owner.Databases.List(r.Context(), asOwner(r), name)
	if err != nil {
		return err
	}
	return ok(w, out)
}

func (s *Server) databaseContents(w http.ResponseWriter, r *http.Request) error {
	ref, err := store.ParseDatabaseRef(r.URL.Query().Get("database"))
	if err != nil {
		return err
	}
	if err := s.onDatabaseServer(ref.Server); err != nil {
		return err
	}
	out, err := s.Owner.Databases.Inspect(r.Context(), asOwner(r), ref.String())
	if err != nil {
		return err
	}
	return ok(w, out)
}

func (s *Server) makeDatabase(w http.ResponseWriter, r *http.Request) error {
	var in wire.DatabaseMake
	if err := decode(r, &in); err != nil {
		return err
	}
	ref, err := store.ParseDatabaseRef(in.Database)
	if err != nil {
		return err
	}
	if err := s.onDatabaseServer(ref.Server); err != nil {
		return err
	}
	if err := s.Owner.Databases.Create(r.Context(), asOwner(r), in.Database); err != nil {
		return err
	}
	return created(w, in)
}

// startJob is POST /jobs/{transfer|backup|restore|drop}. It answers once the
// job is planned and running.
func (s *Server) startJob(w http.ResponseWriter, r *http.Request) error { return s.job(w, r, false) }

// planJob is POST /jobs/{transfer|backup|restore|drop}/plan: what the job
// would do. It has a path of its own because it needs no approval.
func (s *Server) planJob(w http.ResponseWriter, r *http.Request) error { return s.job(w, r, true) }

func (s *Server) job(w http.ResponseWriter, r *http.Request, dry bool) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	dbs := s.Owner.Databases
	var out wire.JobStart
	var err error
	switch r.PathValue("kind") {
	case wire.JobTransfer:
		var in wire.DatabaseTransfer
		if err := decode(r, &in); err != nil {
			return err
		}
		in.DryRun = dry
		out, err = dbs.Transfer(r.Context(), asOwner(r), in)
	case wire.JobBackup:
		var in wire.DatabaseBackup
		if err := decode(r, &in); err != nil {
			return err
		}
		in.DryRun = dry
		out, err = dbs.Backup(r.Context(), asOwner(r), in)
	case wire.JobRestore:
		var in wire.DatabaseRestore
		if err := decode(r, &in); err != nil {
			return err
		}
		in.DryRun = dry
		out, err = dbs.Restore(r.Context(), asOwner(r), in)
	case wire.JobDrop:
		var in wire.DatabaseDrop
		if err := decode(r, &in); err != nil {
			return err
		}
		in.DryRun = dry
		out, err = dbs.Drop(r.Context(), asOwner(r), in)
	default:
		return &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound, Message: "no such kind of job"}}
	}
	if err != nil {
		return err
	}
	if dry {
		return ok(w, out)
	}
	return created(w, out)
}

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	return ok(w, s.Owner.Databases.Jobs(asOwner(r)))
}

// getJob is GET /jobs/{id}?wait=30s: with wait it answers once the job
// ended, or the time is up.
func (s *Server) getJob(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	wait, err := parseWait(r.URL.Query().Get("wait"))
	if err != nil {
		return err
	}
	j, err := s.Owner.Databases.Job(r.Context(), asOwner(r), r.PathValue("id"), wait)
	if err != nil {
		return err
	}
	return ok(w, j)
}

// stopJob ends a job. Like ending a tunnel it only takes away, so it
// needs no approval.
func (s *Server) stopJob(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	j, err := s.Owner.Databases.Stop(r.Context(), asOwner(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, j)
}

func (s *Server) listBackups(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	l, err := s.Owner.Databases.Backups(asOwner(r))
	if err != nil {
		return err
	}
	return ok(w, l)
}

func (s *Server) getBackup(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	b, err := s.Owner.Databases.Kept(asOwner(r), r.PathValue("id"))
	if err != nil {
		return err
	}
	return ok(w, b)
}

func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.NeedDatabases(); err != nil {
		return err
	}
	if err := s.Owner.Databases.DeleteBackup(asOwner(r), r.PathValue("id")); err != nil {
		return err
	}
	return noContent(w)
}
