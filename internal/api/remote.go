package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// remoteTimeout bounds test, uninstall and host-key requests.
const remoteTimeout = 2 * time.Minute

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) error {
	if s.Transport == nil {
		return badRequest("no transport configured")
	}
	c, err := s.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), remoteTimeout)
	defer cancel()
	rep, err := s.Transport.Test(ctx, c)
	if err != nil {
		return err
	}
	return ok(w, rep)
}

func (s *Server) uninstallConnection(w http.ResponseWriter, r *http.Request) error {
	if s.Transport == nil {
		return badRequest("no transport configured")
	}
	c, err := s.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), remoteTimeout)
	defer cancel()
	if err := s.Transport.Uninstall(ctx, c); err != nil {
		return err
	}
	s.Log.Info("runner uninstalled", "connection", c.Name)
	return noContent(w)
}

// HostKeyRequest names a server whose host key to read.
type HostKeyRequest struct {
	Host string `json:"host"`
	Port int    `json:"port,omitempty"`
}

// HostKey is a server's host key, for confirmation before pinning.
type HostKey struct {
	HostKey     string `json:"host_key"`
	Fingerprint string `json:"fingerprint"`
}

func (s *Server) fetchHostKey(w http.ResponseWriter, r *http.Request) error {
	if s.FetchHostKey == nil {
		return badRequest("no transport configured")
	}
	var req HostKeyRequest
	if err := decode(r, &req); err != nil {
		return err
	}
	if req.Port == 0 {
		req.Port = 22
	}
	if req.Host == "" || req.Port < 1 || req.Port > 65535 {
		return badRequest("host and a valid port are required")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	key, err := s.FetchHostKey(ctx, req.Host, req.Port)
	if err != nil {
		return err
	}
	return ok(w, HostKey{
		HostKey:     strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: ssh.FingerprintSHA256(key),
	})
}
