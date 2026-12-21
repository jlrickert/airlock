package api

import (
	"encoding/json"
	"net/http"

	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) listCredentials(w http.ResponseWriter, _ *http.Request) error {
	cs, err := s.Owner.Store.ListCredentials()
	if err != nil {
		return err
	}
	return ok(w, nonNil(cs))
}

func (s *Server) getCredential(w http.ResponseWriter, r *http.Request) error {
	c, err := s.Owner.Store.GetCredential(r.PathValue("name"))
	if err != nil {
		return err
	}
	return ok(w, c)
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) error {
	var req wire.CredentialCreate
	if err := decode(r, &req); err != nil {
		return err
	}
	c, err := s.Owner.CreateCredential(who(r), req)
	if err != nil {
		return err
	}
	return created(w, c)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) error {
	if err := s.Owner.DeleteCredential(who(r), r.PathValue("name")); err != nil {
		return err
	}
	return noContent(w)
}

func (s *Server) importCredentials(w http.ResponseWriter, r *http.Request) error {
	var req wire.CredentialImport
	if err := decode(r, &req); err != nil {
		return err
	}
	res, err := s.Owner.ImportCredentials(who(r), req)
	if err != nil {
		return err
	}
	return ok(w, wire.ImportSummary{Results: res})
}

func (s *Server) exportCredentials(w http.ResponseWriter, r *http.Request) error {
	var req wire.CredentialExport
	if err := decode(r, &req); err != nil {
		return err
	}
	b, _, err := s.Owner.ExportCredentials(who(r), req)
	if err != nil {
		return err
	}
	return ok(w, json.RawMessage(b))
}
