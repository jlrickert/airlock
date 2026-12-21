// Package access decides who may do what. It turns a presented
// credential (an agent token) into a Principal.
package access

import (
	"errors"
	"net/netip"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// Kinds of principal.
const (
	KindAgent = "agent" // an agent token
	KindOwner = "owner" // the owner: the API or the GUI
)

// Why a credential is refused. A Refusal wraps one of them.
var (
	// ErrUnknown means nothing known was presented.
	ErrUnknown = errors.New("unknown credential")
	// ErrGone means the credential is no longer accepted: revoked,
	// replaced, expired, switched off, or used from another address.
	ErrGone = errors.New("credential no longer accepted")
)

// Refusal says why a known principal was refused, for the audit log.
type Refusal struct {
	Kind error
	Why  string
}

func (r *Refusal) Error() string { return r.Why }

func (r *Refusal) Unwrap() error { return r.Kind }

func refuse(kind error, why string) error { return &Refusal{Kind: kind, Why: why} }

// Principal is who is acting, as the audit log names them, and the
// credential they stand on.
type Principal struct {
	audit.Actor
	// agent is the agent token the principal acts as, used from addr.
	agent *store.Token
	addr  netip.Addr
}

// Token is the agent token the principal acts as, if it does.
func (p Principal) Token() (store.Token, bool) {
	if p.agent == nil {
		return store.Token{}, false
	}
	return *p.agent, true
}
