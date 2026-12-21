package wire

import "github.com/jlrickert/airlock/internal/store"

// Status summarizes the gateway's state.
type Status struct {
	Vault       VaultStatus     `json:"vault"`
	Scripts     int             `json:"scripts"`
	Connections int             `json:"connections"`
	Credentials int             `json:"credentials"`
	Tokens      int             `json:"tokens"`
	Breakers    []store.Breaker `json:"breakers"`
}

// VaultStatus says whether the vault exists and is unlocked.
type VaultStatus struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	KDF         string `json:"kdf,omitempty"`
}

// UnlockRequest carries the vault secret.
type UnlockRequest struct {
	Secret string `json:"secret"`
}
