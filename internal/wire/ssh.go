package wire

import (
	"time"

	"github.com/jlrickert/airlock/internal/store"
)

// SSHEndpointInfo shows where the SSH endpoint listens and its host key's
// fingerprint, to check on first connect.
type SSHEndpointInfo struct {
	Listen      string `json:"listen"`
	Fingerprint string `json:"fingerprint"`
	// CertsOnly is true when registered keys are turned off
	// (ssh_endpoint.accept_keys false).
	CertsOnly bool `json:"certs_only,omitempty"`
	// CAFingerprint is the authority that signs certificates for the
	// endpoint, once the first one has been issued.
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
	// Off, KeysOff and CertsOff are the owner's switches from the GUI's
	// Security page: the whole endpoint, registered keys, certificates.
	Off      bool `json:"off,omitempty"`
	KeysOff  bool `json:"keys_off,omitempty"`
	CertsOff bool `json:"certs_off,omitempty"`
}

// Accepts says in a few words what may log in: "off", "keys and
// certificates", "certificates only", "keys only" or "nothing".
func (e SSHEndpointInfo) Accepts() string {
	keys, certs := !e.CertsOnly && !e.KeysOff, !e.CertsOff
	switch {
	case e.Off:
		return "off"
	case keys && certs:
		return "keys and certificates"
	case certs:
		return "certificates only"
	case keys:
		return "keys only"
	}
	return "nothing"
}

// SSHKeyRequest adds a public key for the SSH tunnel endpoint.
type SSHKeyRequest struct {
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	// Token binds the key to an agent token's scope; empty for the
	// owner's own key.
	Token string `json:"token,omitempty"`
}

// SSH certificate lifetimes: what a request without a ttl gets, and the
// most a gateway allows unless its config says otherwise.
const (
	DefaultSSHCertTTL = 8 * time.Hour
	MaxSSHCertTTL     = 24 * time.Hour
)

// SSHCertRequest asks the SSH endpoint's authority to sign a public key.
type SSHCertRequest struct {
	PublicKey string `json:"public_key"`
	// Connections the certificate may reach; empty means every
	// connection the endpoint serves now.
	Connections []string `json:"connections,omitempty"`
	// TTL is a Go duration such as 8h; empty is the default.
	TTL string `json:"ttl,omitempty"`
}

// SSHCertIssued is a new certificate: its record, and the line to save as
// KEY-cert.pub next to the private key.
type SSHCertIssued struct {
	store.SSHCert
	Certificate string `json:"certificate"`
}

// SSHCertList is the endpoint's authority and what it has issued.
type SSHCertList struct {
	// CA is nil until a first certificate is issued.
	CA           *store.SSHCA    `json:"ca,omitempty"`
	Certificates []store.SSHCert `json:"certificates"`
	DefaultTTL   string          `json:"default_ttl"`
	MaxTTL       string          `json:"max_ttl"`
}

// LoginInfo describes one login to the SSH endpoint. It is listed while
// idle too: a client that is logged in with nothing open.
type LoginInfo struct {
	ID string `json:"id"`
	// Kind and Name say who logged in: a registered key, a certificate
	// or an agent token's key.
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Addr       string `json:"addr"`
	Connection string `json:"connection"`
	// Client is the program the client said it is, e.g. OpenSSH_9.9.
	Client string    `json:"client,omitempty"`
	Since  time.Time `json:"since"`
	// Tunnels counts the tunnels open on it, and Shells the shells.
	Tunnels int `json:"tunnels"`
	Shells  int `json:"shells"`
}

// SSHLoginStatus lists the logins to the SSH endpoint.
type SSHLoginStatus struct {
	Logins []LoginInfo `json:"logins"`
}
