package wire

import (
	"time"
)

// SSHEndpointInfo shows where the SSH endpoint listens and its host key's
// fingerprint, to check on first connect.
type SSHEndpointInfo struct {
	Listen      string `json:"listen"`
	Fingerprint string `json:"fingerprint"`
	// Off and KeysOff are the owner's switches from the GUI's
	// Security page: the whole endpoint, registered keys.
	Off     bool `json:"off,omitempty"`
	KeysOff bool `json:"keys_off,omitempty"`
}

// Accepts says in a few words what may log in: "off", "keys" or "nothing".
func (e SSHEndpointInfo) Accepts() string {
	keys := !e.KeysOff
	switch {
	case e.Off:
		return "off"
	case keys:
		return "keys"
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

// LoginInfo describes one login to the SSH endpoint. It is listed while
// idle too: a client that is logged in with nothing open.
type LoginInfo struct {
	ID string `json:"id"`
	// Kind and Name say who logged in: a registered key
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
