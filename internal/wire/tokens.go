package wire

import (
	"time"

	"github.com/jlrickert/airlock/internal/store"
)

// TokenCreated is returned once, with the secret.
type TokenCreated struct {
	Token  store.Token `json:"token"`
	Secret string      `json:"secret"`
}

// SessionInfo is GET /session: the credential the caller is using.
type SessionInfo struct {
	Name    string    `json:"name"`
	Kind    string    `json:"kind"`
	Expires time.Time `json:"expires,omitzero"`
}
