package owner

import (
	"context"
	"errors"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Connection records: Target is the connection; secret records have the
// secret as Subject.
const (
	ConnectionCreate = "connection_create"
	ConnectionUpdate = "connection_update"
	ConnectionDelete = "connection_delete"
	ConnectionImport = "connection_import"
	ConnectionTest   = "connection_test"
	HostKeyPin       = "host_key_pin"
	RunnerUninstall  = "runner_uninstall"
	BreakerReset     = "breaker_reset"
	SecretSet        = "secret_set"
	SecretDelete     = "secret_delete"
)

// How long remote work may take: a test or an uninstall, reading a host
// key.
const (
	RemoteTimeout  = 2 * time.Minute
	HostKeyTimeout = 30 * time.Second
)

// HostKey reads a server's host key for the owner to confirm before it is
// pinned.
func (s *Service) HostKey(ctx context.Context, host string, port int) (wire.HostKey, error) {
	if s.FetchHostKey == nil {
		return wire.HostKey{}, errNoTransport
	}
	if port == 0 {
		port = 22
	}
	if host == "" || port < 1 || port > 65535 {
		return wire.HostKey{}, badRequest("host and a valid port are required")
	}
	ctx, cancel := context.WithTimeout(ctx, HostKeyTimeout)
	defer cancel()
	pk, err := s.FetchHostKey(ctx, host, port)
	if err != nil {
		return wire.HostKey{}, refuse(wire.CodeUnreachable, "could not read the host key of %s port %d: %v", host, port, err)
	}
	return wire.HostKey{HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))), Fingerprint: ssh.FingerprintSHA256(pk)}, nil
}

// Fingerprint is the SHA-256 fingerprint of a key in authorized_keys form,
// or "" when it does not parse.
func Fingerprint(key string) string {
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pk)
}

// SameFingerprint compares a fingerprint the owner typed with a real one;
// the SHA256: prefix may be left off.
func SameFingerprint(typed, real string) bool {
	typed = strings.TrimSpace(typed)
	if !strings.HasPrefix(typed, "SHA256:") {
		typed = "SHA256:" + typed
	}
	return typed == real
}

// CreateConnection creates a connection, filling what it leaves out from
// the owner's defaults for new connections.
func (s *Service) CreateConnection(who audit.Actor, c store.Connection) (store.Connection, error) {
	s.Store.ApplyDefaults(&c)
	c, err := s.Store.CreateConnection(c)
	if err != nil {
		return c, err
	}
	s.record(ConnectionCreate, who, c.Name, "", nil, "host_key", Fingerprint(c.HostKey))
	return c, nil
}

// UpdateConnection applies fn to a connection and saves it.
func (s *Service) UpdateConnection(who audit.Actor, name string, fn func(*store.Connection) error) (store.Connection, error) {
	var old string
	c, err := s.Store.UpdateConnection(name, func(c *store.Connection) error {
		old = Fingerprint(c.HostKey)
		return fn(c)
	})
	if err != nil {
		return c, err
	}
	var attrs []any
	if fp := Fingerprint(c.HostKey); fp != old {
		attrs = append(attrs, "host_key", fp)
	}
	s.record(ConnectionUpdate, who, name, "", nil, attrs...)
	return c, nil
}

// PinHostKey pins a host key the owner confirmed.
func (s *Service) PinHostKey(who audit.Actor, name, key string) error {
	fp := Fingerprint(strings.TrimSpace(key))
	if fp == "" {
		return badRequest("that is not a host key; read it from the server again")
	}
	var old string
	_, err := s.Store.UpdateConnection(name, func(c *store.Connection) error {
		old, c.HostKey = Fingerprint(c.HostKey), strings.TrimSpace(key)
		return nil
	})
	if err != nil {
		return err
	}
	s.record(HostKeyPin, who, name, "", nil, "old", old, "new", fp)
	return nil
}

// DeleteConnection deletes a connection.
func (s *Service) DeleteConnection(who audit.Actor, name string) error {
	if err := s.Store.DeleteConnection(name); err != nil {
		return err
	}
	s.record(ConnectionDelete, who, name, "", nil)
	return nil
}

// ImportConnections creates or replaces connections, all or nothing. An
// item without host_key needs host_key_fingerprint: the key is read from
// the server and pinned only when it matches.
func (s *Service) ImportConnections(ctx context.Context, who audit.Actor, items []wire.ConnectionFileItem, replace bool) ([]store.ImportResult, error) {
	if len(items) == 0 {
		return nil, badRequest("nothing to import")
	}
	batch := make([]store.Connection, 0, len(items))
	for _, it := range items {
		c := it.Connection
		s.Store.ApplyDefaults(&c)
		switch {
		case c.HostKey != "" && it.HostKeyFingerprint != "":
			return nil, badRequest("connection %s: give host_key or host_key_fingerprint, not both", c.Name)
		case c.HostKey == "" && it.HostKeyFingerprint == "":
			return nil, badRequest("connection %s: give host_key, or host_key_fingerprint to read the key from the server and check it", c.Name)
		case c.HostKey == "":
			hk, err := s.HostKey(ctx, c.Host, c.Port)
			if err != nil {
				return nil, refuse(Code(err), "connection %s: %v", c.Name, err)
			}
			if !SameFingerprint(it.HostKeyFingerprint, hk.Fingerprint) {
				return nil, refuse(wire.CodeInvalid, "connection %s: the server presents host key %s, not %s; nothing was imported",
					c.Name, hk.Fingerprint, strings.TrimSpace(it.HostKeyFingerprint))
			}
			c.HostKey = hk.HostKey
		}
		batch = append(batch, c)
	}
	res, err := s.Store.ImportConnections(batch, replace)
	if err != nil {
		return nil, err
	}
	// One record per connection, so each connection's activity shows it.
	for _, r := range res {
		s.record(ConnectionImport, who, r.Name, "", nil, "action", r.Action)
	}
	return res, nil
}

// TestConnection connects to a server, checks the runner, and reports. A
// kept runner that is missing or differs is installed, so a test is a
// change too.
func (s *Service) TestConnection(ctx context.Context, who audit.Actor, name string) (wire.TestReport, error) {
	if s.Transport == nil {
		return wire.TestReport{}, errNoTransport
	}
	c, err := s.Store.GetConnection(name)
	if err != nil {
		return wire.TestReport{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, RemoteTimeout)
	defer cancel()
	rep, err := s.Transport.Test(ctx, c)
	s.record(ConnectionTest, who, name, "", err, "runner_status", rep.RunnerStatus)
	return rep, err
}

// UninstallRunner removes the kept runner from a server.
func (s *Service) UninstallRunner(ctx context.Context, who audit.Actor, name string) error {
	if s.Transport == nil {
		return errNoTransport
	}
	c, err := s.Store.GetConnection(name)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, RemoteTimeout)
	defer cancel()
	err = s.Transport.Uninstall(ctx, c)
	s.record(RunnerUninstall, who, name, "", err)
	return err
}

// ResetBreaker unblocks a connection whose breaker opened, and says
// whether it was blocked. Only a cleared block is audited.
func (s *Service) ResetBreaker(who audit.Actor, name string) (cleared bool, err error) {
	if _, err := s.Store.GetConnection(name); err != nil {
		return false, err
	}
	switch err := s.Store.ResetBreaker(name); {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	s.record(BreakerReset, who, name, "", nil)
	return true, nil
}

// SetSecret seals a connection secret in the vault.
func (s *Service) SetSecret(who audit.Actor, conn, name string, value []byte) (store.Connection, error) {
	k, err := s.Vault.Keyring()
	if err != nil {
		return store.Connection{}, err
	}
	c, err := s.Store.SetConnectionSecret(conn, name, value, k)
	if err != nil {
		return c, err
	}
	s.record(SecretSet, who, conn, name, nil)
	return c, nil
}

// DeleteSecret removes a connection secret.
func (s *Service) DeleteSecret(who audit.Actor, conn, name string) (store.Connection, error) {
	c, err := s.Store.DeleteConnectionSecret(conn, name)
	if err != nil {
		return c, err
	}
	s.record(SecretDelete, who, conn, name, nil)
	return c, nil
}
