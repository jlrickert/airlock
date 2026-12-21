package access

import (
	"net/netip"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
)

// Endpoints a bearer credential is presented at. The name is what a
// token's "last used" says, and what an auth_failed record names.
const (
	EndpointMCP = "mcp"
)

// Authority checks credentials against the store.
type Authority struct {
	Store *store.Store
	// Audit receives an auth_failed record for an unknown credential.
	// What a known principal is refused is recorded by whoever asked, on
	// the record of what was tried.
	Audit *audit.Log
	// Now is the clock (default time.Now).
	Now func() time.Time

	mu     sync.Mutex
	failed map[string]failures
}

// New returns an Authority.
func New(st *store.Store, log *audit.Log) *Authority {
	return &Authority{Store: st, Audit: log}
}

func (a *Authority) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func via(endpoint string) string {
	if endpoint == EndpointMCP {
		return audit.ViaMCP
	}
	return audit.ViaAPI
}

// failures counts unknown credentials from one address since its last
// auth_failed record.
type failures struct {
	last time.Time
	more int
}

// failedEvery is how often one address gets an auth_failed record;
// between records its failures are counted, so a client that keeps
// guessing cannot fill the log.
const failedEvery = time.Minute

// unknown records an unknown credential presented at endpoint.
func (a *Authority) unknown(endpoint, addr string) error {
	now, key := a.now(), passwd.Key(addr)
	a.mu.Lock()
	if a.failed == nil {
		a.failed = map[string]failures{}
	}
	if len(a.failed) > 4096 {
		for k, f := range a.failed {
			if now.Sub(f.last) >= failedEvery {
				delete(a.failed, k)
			}
		}
	}
	f, seen := a.failed[key]
	record := !seen || now.Sub(f.last) >= failedEvery
	if record {
		a.failed[key] = failures{last: now}
	} else {
		f.more++
		a.failed[key] = f
	}
	a.mu.Unlock()
	if record {
		attrs := []any{"endpoint", endpoint}
		if f.more > 0 {
			attrs = append(attrs, "repeated", f.more)
		}
		a.Audit.Record(audit.Event{Type: audit.AuthFailed, Actor: audit.Actor{Via: via(endpoint), Addr: addr},
			Err: ErrUnknown, Attrs: attrs})
	}
	return ErrUnknown
}

// Agent is the principal for an agent token's secret presented at
// endpoint from addr. An unknown secret is ErrUnknown; a known token used
// from an address it does not allow comes back named, with a Refusal.
func (a *Authority) Agent(secret, addr, endpoint string) (Principal, error) {
	tok, err := a.Store.LookupToken(secret)
	if err != nil || tok.Kind != store.TokenAgent {
		return Principal{}, a.unknown(endpoint, addr)
	}
	p := Principal{Actor: audit.Actor{Name: tok.Name, Kind: KindAgent, Via: via(endpoint), Addr: addr},
		agent: &tok}
	if p.addr, err = netip.ParseAddr(addr); err != nil || !tok.AllowsAddr(p.addr) {
		return p, refuse(ErrGone, "address not allowed")
	}
	a.Store.NoteTokenUse(tok.Name, addr, endpoint)
	return p, nil
}
