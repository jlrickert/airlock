// Package access decides who may do what. It turns a presented
// credential (an agent token, an owner's grant, a key or certificate at
// the SSH endpoint) into a Principal, and checks what the principal asks
// for against the token's scope and the connection. One check does both
// jobs: it runs when something opens, and again for as long as it stays
// open.
package access

import (
	"errors"
	"net/netip"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// Kinds of principal.
const (
	KindAgent   = "agent"   // an agent token, or an SSH key bound to one
	KindOwner   = "owner"   // the owner: a grant, the API or the GUI
	KindSSHKey  = "sshkey"  // the owner's registered key at the SSH endpoint
	KindSSHCert = "sshcert" // a certificate at the SSH endpoint
)

// Why a credential is refused. A Refusal wraps one of them.
var (
	// ErrUnknown means nothing known was presented.
	ErrUnknown = errors.New("unknown credential")
	// ErrGone means the credential is no longer accepted: revoked,
	// replaced, expired, switched off, or used from another address.
	ErrGone = errors.New("credential no longer accepted")
	// ErrScope means the token or grant does not cover what was asked.
	ErrScope = errors.New("outside the credential's scope")
	// ErrNoDest means the connection does not offer what was asked.
	ErrNoDest = errors.New("the connection does not offer that")
)

// Refusal says why a known principal was refused, for the audit log.
type Refusal struct {
	Kind error
	Why  string
}

func (r *Refusal) Error() string { return r.Why }

func (r *Refusal) Unwrap() error { return r.Kind }

func refuse(kind error, why string) error { return &Refusal{Kind: kind, Why: why} }

// Action is what a principal asks to do on a connection: reach one
// loopback port or one named service, or a shell.
type Action struct {
	Connection string
	Port       int
	Service    string
	Shell      bool
	// Reach asks only to log in to the connection, which needs something
	// on offer there: a port or a service, or a shell when Shell is set
	// too.
	Reach bool
	// Database is the database to use, or a server alone, and DBAction what
	// for: one of store.DBActions, or "" to look at it. See
	// Authority.Database.
	Database store.DatabaseRef
	DBAction string
}

// Principal is who is acting, as the audit log names them, and the
// credential they stand on. The zero value's check always passes.
type Principal struct {
	audit.Actor
	// Grant is the ID of the owner's grant the principal stands on.
	Grant string
	// Command is the ID an agent's CLI gave for the command it runs, so
	// that the command's tunnels list together. It is the client's claim.
	Command string
	// Until is when the credential runs out; zero is never.
	Until time.Time

	auth *Authority
	// agent is the agent token the principal acts as, used from addr.
	agent *store.Token
	addr  netip.Addr
	// cred returns why the credential itself is no longer accepted.
	cred func() error
	// grant is what an owner's grant covers.
	grant *grant
	// act is what Allow let the principal do, and was the service it
	// named as it stood then.
	act Action
	was *store.Service
	// db is the database Database let the principal use, as it stood then.
	db *Database
	// also is an extra condition from With.
	also func() bool
}

// Check runs the principal's check again: the credential still stands
// and still covers what Allow let it do. It returns a *Refusal.
func (p Principal) Check() error {
	if p.auth != nil {
		if _, err := p.auth.permits(&p, p.act); err != nil {
			return err
		}
	}
	if p.also != nil && !p.also() {
		return refuse(ErrGone, "no longer allowed")
	}
	return nil
}

// Valid reports whether Check passes.
func (p Principal) Valid() bool { return p.Check() == nil }

// With returns p with a further condition on its check.
func (p Principal) With(cond func() bool) Principal {
	if prev := p.also; prev != nil {
		p.also = func() bool { return prev() && cond() }
	} else {
		p.also = cond
	}
	return p
}

// Token is the agent token the principal acts as, if it does.
func (p Principal) Token() (store.Token, bool) {
	if p.agent == nil {
		return store.Token{}, false
	}
	return *p.agent, true
}

// Entry is where the command an owner's grant was issued to said it
// takes the bytes in.
func (p Principal) Entry() string {
	if p.grant == nil {
		return ""
	}
	return p.grant.Entry
}

// Parent names what the principal's tunnels and shells belong to: the
// SSH login, the owner's grant, or the agent's command.
func (p Principal) Parent() string {
	switch {
	case p.Login != "":
		return p.Login
	case p.Grant != "":
		return p.Grant
	default:
		return p.Command
	}
}
