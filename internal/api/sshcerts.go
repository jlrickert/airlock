package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/jlrickert/airlock/internal/wire"
)

var errNoSSHEndpoint = &httpError{status: http.StatusNotFound, body: wire.Error{Code: wire.CodeNotFound,
	Message: "the SSH endpoint is not enabled on this gateway (ssh_endpoint in airlockd.json)"}}

func (s *Server) listSSHCerts(w http.ResponseWriter, _ *http.Request) error {
	if s.Owner.SSHEndpoint == nil {
		return errNoSSHEndpoint
	}
	certs, err := s.Owner.Store.ListSSHCerts()
	if err != nil {
		return err
	}
	def, most := s.Owner.CertTTLs()
	out := wire.SSHCertList{Certificates: nonNil(certs), DefaultTTL: def.String(), MaxTTL: most.String()}
	if ca, err := s.Owner.Store.GetSSHCA(); err == nil {
		out.CA = &ca
	}
	return ok(w, out)
}

// issueSSHCert signs the caller's public key for the SSH endpoint. Like
// every owner change it waits for the passkey when approval is on, so a
// certificate is approved once and then works until it expires.
func (s *Server) issueSSHCert(w http.ResponseWriter, r *http.Request) error {
	var in wire.SSHCertRequest
	if err := decode(r, &in); err != nil {
		return err
	}
	var ttl time.Duration
	if in.TTL != "" {
		var err error
		if ttl, err = time.ParseDuration(in.TTL); err != nil || ttl < time.Minute {
			return badRequest("ttl must be a duration of at least 1m, like 8h")
		}
	}
	out, err := s.Owner.IssueSSHCert(who(r), in.PublicKey, in.Connections, ttl)
	if err != nil {
		return err
	}
	return created(w, out)
}

// revokeSSHCert revokes a certificate. It only takes access away, so it
// does not wait for approval.
func (s *Server) revokeSSHCert(w http.ResponseWriter, r *http.Request) error {
	serial, err := strconv.ParseUint(r.PathValue("serial"), 10, 64)
	if err != nil {
		return badRequest("a certificate is named by its serial number")
	}
	rec, err := s.Owner.RevokeSSHCert(who(r), serial)
	if err != nil {
		return err
	}
	return ok(w, rec)
}
