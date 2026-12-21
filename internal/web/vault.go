package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/wire"
)

type vaultData struct {
	Vault wire.VaultStatus
	Error string
}

func (s *Server) renderVault(w http.ResponseWriter, r *http.Request, problem string, code int) {
	vs, err := s.cfg.Owner.VaultStatus()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.show(w, r, "vault", "Vault", "/vault", vaultData{Vault: vs, Error: problem}, code)
}

func (s *Server) vaultPage(w http.ResponseWriter, r *http.Request) {
	s.renderVault(w, r, "", http.StatusOK)
}

func (s *Server) unlockVault(w http.ResponseWriter, r *http.Request) {
	secret := []byte(r.PostFormValue("secret"))
	err := s.cfg.Owner.Unlock(r.Context(), who(r), secret)
	clear(secret)
	switch owner.Code(err) {
	case "":
	case wire.CodeRateLimited:
		s.renderVault(w, r, "Too many wrong secrets. Wait a few minutes and try again.", http.StatusTooManyRequests)
		return
	case wire.CodeUnauthorized:
		s.renderVault(w, r, "That secret does not open the vault.", http.StatusUnprocessableEntity)
		return
	default:
		msg, code, ok := userError(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		s.renderVault(w, r, msg, code)
		return
	}
	redirectNotice(w, r, "/vault", "vault-unlocked")
}
