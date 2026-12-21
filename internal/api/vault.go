package api

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/wire"
)

func (s *Server) vaultStatus(w http.ResponseWriter, _ *http.Request) error {
	vs, err := s.Owner.VaultStatus()
	if err != nil {
		return err
	}
	return ok(w, vs)
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) error {
	st, err := s.Owner.Status()
	if err != nil {
		return err
	}
	return ok(w, st)
}

func (s *Server) unlockVault(w http.ResponseWriter, r *http.Request) error {
	var req wire.UnlockRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	secret := []byte(req.Secret)
	err := s.Owner.Unlock(r.Context(), who(r), secret)
	clear(secret)
	if err != nil {
		return err
	}
	return s.vaultStatus(w, r)
}
