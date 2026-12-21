package api

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) error {
	tags := r.URL.Query()["tag"]
	cs, err := s.Owner.Store.ListConnections()
	if err != nil {
		return err
	}
	cs = slices.DeleteFunc(cs, func(c store.Connection) bool { return !c.HasAnyTag(tags) })
	return ok(w, nonNil(cs))
}

func (s *Server) createConnection(w http.ResponseWriter, r *http.Request) error {
	var c store.Connection
	if err := decode(r, &c); err != nil {
		return err
	}
	c, err := s.Owner.CreateConnection(who(r), c)
	if err != nil {
		return err
	}
	return created(w, c)
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request) error {
	c, err := s.Owner.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) updateConnection(w http.ResponseWriter, r *http.Request) error {
	var in store.Connection
	if err := decode(r, &in); err != nil {
		return err
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		return badRequest("connections cannot be renamed")
	}
	c, err := s.Owner.UpdateConnection(who(r), name, func(c *store.Connection) error {
		*c = in
		c.Name = name
		return nil
	})
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteConnection(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) listBreakers(w http.ResponseWriter, _ *http.Request) error {
	bs, err := s.Owner.Store.ListBreakers()
	if err != nil {
		return err
	}
	return ok(w, nonNil(bs))
}

func (s *Server) resetBreaker(w http.ResponseWriter, r *http.Request) error {
	name := r.PathValue("name")
	cleared, err := s.Owner.ResetBreaker(who(r), name)
	if err != nil {
		return err
	}
	if !cleared {
		return fmt.Errorf("%s is not blocked: %w", name, store.ErrNotFound)
	}
	return noContent(w)
}

func (s *Server) importConnections(w http.ResponseWriter, r *http.Request) error {
	var req wire.ConnectionImport
	if err := decode(r, &req); err != nil {
		return err
	}
	res, err := s.Owner.ImportConnections(r.Context(), who(r), req.Items, req.Replace)
	if err != nil {
		return err
	}
	return ok(w, wire.ImportSummary{Results: res})
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) error {
	rep, err := s.Owner.TestConnection(r.Context(), who(r), r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, rep)
}

func (s *Server) uninstallConnection(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.UninstallRunner(r.Context(), who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) fetchHostKey(w http.ResponseWriter, r *http.Request) error {
	var req wire.HostKeyRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	hk, err := s.Owner.HostKey(r.Context(), req.Host, req.Port)
	if err != nil {
		return err
	}
	return ok(w, hk)
}

// setSecret is PUT /connections/{name}/secrets/{secret}. It answers with
// the connection, which lists secret names and when each was set.
func (s *Server) setSecret(w http.ResponseWriter, r *http.Request) error {
	var in wire.SecretSet
	if err := decode(r, &in); err != nil {
		return err
	}
	value := []byte(in.Value)
	defer clear(value)
	c, err := s.Owner.SetSecret(who(r), r.PathValue("name"), r.PathValue("secret"), value)
	if err != nil {
		return err
	}
	return ok(w, c)
}

// deleteSecret is DELETE /connections/{name}/secrets/{secret}.
func (s *Server) deleteSecret(w http.ResponseWriter, r *http.Request) error {
	if _, err := s.Owner.DeleteSecret(who(r), r.PathValue("name"), r.PathValue("secret")); err != nil {
		return err
	}
	return noContent(w)
}
