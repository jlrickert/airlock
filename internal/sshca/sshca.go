// Package sshca signs short-lived OpenSSH user certificates.
//
// The SSH endpoint's own certificate
// authority signs the owner's key, so the owner logs in to airlockd with a
// certificate instead of a registered key.
package sshca

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Backdate is how far before now a certificate's validity starts, so a
// server whose clock runs a little behind still accepts it.
const Backdate = time.Minute

// Extensions a certificate may carry. A certificate with no extension
// gets none of these from sshd.
const (
	PermitPTY            = "permit-pty"
	PermitPortForwarding = "permit-port-forwarding"
)

// Request describes a certificate to sign.
type Request struct {
	// Key is the public key the certificate is for.
	Key ssh.PublicKey
	// Serial and KeyID identify the certificate in logs.
	Serial uint64
	KeyID  string
	// Principals are the login names it is valid for; at least one.
	Principals []string
	// Now and TTL give the validity: Now-Backdate until Now+TTL.
	Now time.Time
	TTL time.Duration
	// Extensions are the permit-* extensions to grant.
	Extensions []string
	// SourceAddresses limits where the certificate may be used from
	// (the source-address critical option); empty leaves it out.
	SourceAddresses []netip.Prefix
}

// Sign returns a user certificate for req signed by ca.
func Sign(ca ssh.Signer, req Request) (*ssh.Certificate, error) {
	if req.Key == nil {
		return nil, errors.New("ssh certificate: no key")
	}
	if _, isCert := req.Key.(*ssh.Certificate); isCert {
		return nil, errors.New("ssh certificate: the key is itself a certificate")
	}
	if len(req.Principals) == 0 {
		return nil, errors.New("ssh certificate: no principals")
	}
	for _, p := range req.Principals {
		if p == "" || strings.ContainsAny(p, ",\n") {
			return nil, fmt.Errorf("ssh certificate: bad principal %q", p)
		}
	}
	if req.TTL <= 0 {
		return nil, errors.New("ssh certificate: no lifetime")
	}
	cert := &ssh.Certificate{
		Key:             req.Key,
		Serial:          req.Serial,
		CertType:        ssh.UserCert,
		KeyId:           req.KeyID,
		ValidPrincipals: req.Principals,
		ValidAfter:      unix(req.Now.Add(-Backdate)),
		ValidBefore:     unix(req.Now.Add(req.TTL)),
		Permissions:     ssh.Permissions{Extensions: map[string]string{}},
	}
	for _, e := range req.Extensions {
		cert.Extensions[e] = ""
	}
	if len(req.SourceAddresses) > 0 {
		list := make([]string, len(req.SourceAddresses))
		for i, p := range req.SourceAddresses {
			list[i] = p.String()
		}
		cert.CriticalOptions = map[string]string{"source-address": strings.Join(list, ",")}
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return nil, fmt.Errorf("ssh certificate: %w", err)
	}
	return cert, nil
}

func unix(t time.Time) uint64 {
	if u := t.Unix(); u > 0 {
		return uint64(u)
	}
	return 0
}

// Line is cert as the one line of an OpenSSH -cert.pub file.
func Line(cert *ssh.Certificate) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
}
