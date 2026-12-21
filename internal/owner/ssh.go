package owner

import (
	"slices"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/sshca"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// SSH endpoint records. A key's Subject is its name, a certificate's its
// serial.
const (
	SSHKeyCreate  = "sshkey_create"
	SSHKeyDelete  = "sshkey_delete"
	SSHCertIssue  = "sshcert_issue"
	SSHCertRevoke = "sshcert_revoke"
)

// AddSSHKey registers a public key for the SSH endpoint, bound to an agent
// token or else standing for the owner.
func (s *Service) AddSSHKey(who audit.Actor, name, publicKey, token string) (store.SSHKey, error) {
	k, err := s.Store.AddSSHKey(name, publicKey, token)
	if err != nil {
		return k, err
	}
	s.record(SSHKeyCreate, who, "", k.Name, nil, "fingerprint", k.Fingerprint, "token", k.Token)
	return k, nil
}

// DeleteSSHKey removes a registered key.
func (s *Service) DeleteSSHKey(who audit.Actor, name string) error {
	if err := s.Store.DeleteSSHKey(name); err != nil {
		return err
	}
	s.record(SSHKeyDelete, who, "", name, nil)
	return nil
}

// CertTTLs are the default and longest lifetimes of a certificate.
func (s *Service) CertTTLs() (def, max time.Duration) {
	max = wire.MaxSSHCertTTL
	if s.SSHCertMaxTTL > 0 {
		max = s.SSHCertMaxTTL
	}
	return min(wire.DefaultSSHCertTTL, max), max
}

// ReachesSSHEndpoint reports whether the SSH endpoint has anything to
// offer on c: tunnel ports or, with shells on, a shell.
func (s *Service) ReachesSSHEndpoint(c store.Connection) bool {
	return c.HasTunnels() || (s.Shells != nil && c.AllowShell)
}

// IssueSSHCert signs a public key for the SSH endpoint, for the named
// connections or else every one it reaches. ttl zero is the default.
func (s *Service) IssueSSHCert(who audit.Actor, publicKey string, connections []string, ttl time.Duration) (wire.SSHCertIssued, error) {
	if s.SSHEndpoint == nil {
		return wire.SSHCertIssued{}, errNoSSHEndpoint
	}
	key, _, err := store.ParseSSHPublicKey(publicKey)
	if err != nil {
		return wire.SSHCertIssued{}, err
	}
	def, most := s.CertTTLs()
	switch {
	case ttl == 0:
		ttl = def
	case ttl < time.Minute:
		return wire.SSHCertIssued{}, badRequest("ttl must be at least 1m")
	case ttl > most:
		return wire.SSHCertIssued{}, badRequest("ttl is at most %s on this gateway (ssh_endpoint.max_cert_ttl)", most)
	}
	conns, err := s.Store.ListConnections()
	if err != nil {
		return wire.SSHCertIssued{}, err
	}
	var names []string
	for _, c := range conns {
		if s.ReachesSSHEndpoint(c) {
			names = append(names, c.Name)
		}
	}
	principals := names
	if len(connections) > 0 {
		principals = connections
		for _, n := range principals {
			if !slices.Contains(names, n) {
				if !slices.ContainsFunc(conns, func(c store.Connection) bool { return c.Name == n }) {
					return wire.SSHCertIssued{}, badRequest("there is no connection %s", n)
				}
				return wire.SSHCertIssued{}, badRequest("%s has no tunnel ports and does not allow shells, so the SSH endpoint has nothing to offer on it", n)
			}
		}
	}
	if len(principals) == 0 {
		return wire.SSHCertIssued{}, badRequest("no connection has tunnel ports or allows shells yet, so there is nothing a certificate could reach")
	}
	k, err := s.Vault.Keyring()
	if err != nil {
		return wire.SSHCertIssued{}, err
	}
	ca, _, err := s.Store.SSHCASigner(k)
	if err != nil {
		return wire.SSHCertIssued{}, err
	}
	now := s.now()
	var cert *ssh.Certificate
	rec, err := s.Store.IssueSSHCert(store.SSHCert{Fingerprint: ssh.FingerprintSHA256(key), Connections: principals,
		IssuedBy: who.Name, Expires: now.Add(ttl).UTC().Truncate(time.Second)},
		func(serial uint64) error {
			var err error
			cert, err = sshca.Sign(ca, sshca.Request{Key: key, Serial: serial, KeyID: "owner:" + strconv.FormatUint(serial, 10),
				Principals: principals, Now: now, TTL: ttl, Extensions: []string{sshca.PermitPTY, sshca.PermitPortForwarding}})
			return err
		})
	if err != nil {
		return wire.SSHCertIssued{}, err
	}
	s.record(SSHCertIssue, who, "", strconv.FormatUint(rec.Serial, 10), nil, "fingerprint", rec.Fingerprint,
		"connections", rec.Connections, "expires", rec.Expires)
	return wire.SSHCertIssued{SSHCert: rec, Certificate: sshca.Line(cert)}, nil
}

// RevokeSSHCert revokes a certificate.
func (s *Service) RevokeSSHCert(who audit.Actor, serial uint64) (store.SSHCert, error) {
	rec, err := s.Store.RevokeSSHCert(serial)
	if err != nil {
		return rec, err
	}
	s.record(SSHCertRevoke, who, "", strconv.FormatUint(serial, 10), nil, "fingerprint", rec.Fingerprint)
	return rec, nil
}
