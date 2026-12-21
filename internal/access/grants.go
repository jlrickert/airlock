package access

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// GrantPrefix starts every grant secret.
const GrantPrefix = "alt_"

// maxGrants bounds each table so a flood cannot grow it.
const maxGrants = 256

// ErrFull means too many grants are live; try again later.
var ErrFull = errors.New("too many open grants")

// grant is a live grant: what it is for (wire.Grant), the token that
// asked for it. Tying the grant to
// its token means revoking or replacing that token ends the grant.
type grant struct {
	wire.Grant
	owner store.Token
}

// covers reports whether the grant is for exactly this.
func (g *grant) covers(act Action) bool {
	switch {
	case act.Reach || g.Connection != act.Connection:
		return false
	case act.Service != "":
		return g.Service == act.Service
	}
	return g.Service == "" && g.Port == act.Port
}

func newSecret() (secret, id string, err error) {
	b := make([]byte, 32+6)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	return GrantPrefix + base64.RawURLEncoding.EncodeToString(b[:32]), hex.EncodeToString(b[32:]), nil
}

// Grants holds owners' tunnel grants, keyed by the secret's hash. A grant
// lets an owner's CLI open tunnels to one port or one service on one
// connection: the owner's token never reaches /tunnel itself, as a grant
// is issued by a (passkey-approved) API request and is worth only that
// destination. Grants live in memory; a restart drops them.
type Grants struct {
	// Now is the clock (default time.Now).
	Now func() time.Time
	// Changed, when set, is called after a grant is revoked, so what was
	// opened with it can be checked at once.
	Changed func()

	mu sync.Mutex
	m  map[string]*grant
}

func (g *Grants) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// sweep drops expired grants. Call with mu held.
func (g *Grants) sweep(now time.Time) {
	for k, gr := range g.m {
		if !now.Before(gr.Expires) {
			delete(g.m, k)
		}
	}
}

// Issue makes a grant for tok from want's Connection, Port, Service,
// Entry and Expires, and returns its secret, which is not kept.
func (g *Grants) Issue(tok store.Token, want wire.Grant) (string, wire.Grant, error) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.m == nil {
		g.m = map[string]*grant{}
	}
	g.sweep(now)
	if len(g.m) >= maxGrants {
		return "", wire.Grant{}, ErrFull
	}
	secret, id, err := newSecret()
	if err != nil {
		return "", wire.Grant{}, err
	}
	gr := &grant{Grant: wire.Grant{ID: id, Token: tok.Name, Connection: want.Connection, Port: want.Port, Service: want.Service,
		Entry: want.Entry, Created: now, Expires: want.Expires}, owner: tok}
	g.m[store.HashToken(secret)] = gr
	return secret, gr.Grant, nil
}

// lookup returns the live grant for a secret.
func (g *Grants) lookup(secret string) (grant, bool) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	k := store.HashToken(secret)
	gr := g.m[k]
	if gr == nil {
		return grant{}, false
	}
	if !now.Before(gr.Expires) {
		delete(g.m, k)
		return grant{}, false
	}
	return *gr, true
}

// live reports whether the grant id is still held.
func (g *Grants) live(id string) bool {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, gr := range g.m {
		if gr.ID == id {
			return now.Before(gr.Expires)
		}
	}
	return false
}

// Revoke drops the grant with this id and returns it, with false if none
// was held. Tunnels opened with it end.
func (g *Grants) Revoke(id string) (wire.Grant, bool) {
	g.mu.Lock()
	var dropped wire.Grant
	found := false
	for k, gr := range g.m {
		if gr.ID == id {
			delete(g.m, k)
			dropped, found = gr.Grant, true
		}
	}
	g.mu.Unlock()
	if found && g.Changed != nil {
		g.Changed()
	}
	return dropped, found
}

// List returns live grants, oldest first.
func (g *Grants) List() []wire.Grant {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.sweep(now)
	out := make([]wire.Grant, 0, len(g.m))
	for _, gr := range g.m {
		out = append(out, gr.Grant)
	}
	slices.SortFunc(out, func(a, b wire.Grant) int { return a.Created.Compare(b.Created) })
	return out
}
