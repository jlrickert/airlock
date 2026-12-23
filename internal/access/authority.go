package access

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Endpoints a bearer credential is presented at. The name is what a
// token's "last used" says, and what an auth_failed record names.
const (
	EndpointMCP    = "mcp"
	EndpointTunnel = "tunnel"
	EndpointShell  = "shell"
)

// Authority checks credentials against the store.
type Authority struct {
	Store *store.Store
	// Grants are owners' tunnel grants; Shells their single-use passes to
	// open one shell.
	Grants *Grants
	Shells *Passes
	// Audit receives an auth_failed record for an unknown credential.
	// What a known principal is refused is recorded by whoever asked, on
	// the record of what was tried.
	Audit *audit.Log
	// Now is the clock for certificates (default time.Now).
	Now func() time.Time

	mu     sync.Mutex
	failed map[string]failures
}

// New returns an Authority with empty grant tables.
func New(st *store.Store, log *audit.Log) *Authority {
	return &Authority{Store: st, Grants: &Grants{}, Shells: &Passes{}, Audit: log}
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
		Until: tok.Expires, auth: a, agent: &tok}
	if p.addr, err = netip.ParseAddr(addr); err != nil || !tok.AllowsAddr(p.addr) {
		return p, refuse(ErrGone, "address not allowed")
	}
	a.Store.NoteTokenUse(tok.Name, addr, endpoint)
	return p, nil
}

// Bearer is the principal for the bearer credential of a tunnel or shell
// request: an agent token, or an owner's grant. Owner and CLI session
// tokens themselves are unknown here, so what an owner opens always
// passes the owner's approval.
func (a *Authority) Bearer(secret, addr, endpoint string) (Principal, error) {
	if !strings.HasPrefix(secret, GrantPrefix) {
		return a.Agent(secret, addr, endpoint)
	}
	p := Principal{Actor: audit.Actor{Kind: KindOwner, Via: audit.ViaAPI, Addr: addr}, auth: a}
	owner := func(tok store.Token) error {
		if _, err := a.Store.CurrentToken(tok); err != nil {
			return refuse(ErrGone, "the grant's token was revoked or has expired")
		}
		return nil
	}
	if endpoint == EndpointShell {
		pass, ok := a.Shells.Take(secret)
		if !ok || owner(pass.owner) != nil {
			return Principal{}, a.unknown(endpoint, addr)
		}
		p.Name, p.Grant = pass.Token, pass.ID
		p.grant = &grant{Grant: wire.Grant{Connection: pass.Subject}, shell: true}
		p.cred = func() error { return owner(pass.owner) }
		return p, nil
	}
	gr, ok := a.Grants.lookup(secret)
	if ok && owner(gr.owner) != nil {
		_, _ = a.Grants.Revoke(gr.ID)
		ok = false
	}
	if !ok {
		return Principal{}, a.unknown(endpoint, addr)
	}
	p.Name, p.Grant, p.Until, p.grant = gr.Token, gr.ID, gr.Expires, &gr
	p.cred = func() error {
		if !a.Grants.live(gr.ID) {
			return refuse(ErrGone, "grant revoked or expired")
		}
		return owner(gr.owner)
	}
	return p, nil
}

// admits is the check that the owner still lets keys, or certificates,
// log in to the SSH endpoint.
func (a *Authority) admits(cert bool) error {
	if sw, _ := a.Store.Switches(); !sw.AdmitsSSH(cert) {
		return refuse(ErrGone, "ssh endpoint or this way of logging in turned off")
	}
	return nil
}

// SSHKey is the principal for a registered key logging in to the SSH
// endpoint from addr. It stands while the key is registered and keys are
// admitted. A key bound to an agent token acts as that token: named for
// it, and held to its scope, address list and lifetime.
func (a *Authority) SSHKey(k store.SSHKey, addr netip.Addr) (Principal, error) {
	p := Principal{Actor: audit.Actor{Name: k.Name, Kind: KindSSHKey, Via: audit.ViaSSH, Addr: addr.Unmap().String()}, auth: a}
	p.cred = func() error {
		if err := a.admits(false); err != nil {
			return err
		}
		keys, err := a.Store.ListSSHKeys()
		if err != nil || !slices.ContainsFunc(keys, func(o store.SSHKey) bool { return o.Fingerprint == k.Fingerprint }) {
			return refuse(ErrGone, "key removed")
		}
		return nil
	}
	if k.Token != "" {
		tok, err := a.Store.GetToken(k.Token)
		if err != nil || tok.Kind != store.TokenAgent {
			return p, refuse(ErrGone, "the key's token is gone")
		}
		p.Name, p.Kind, p.Until, p.agent, p.addr = tok.Name, KindAgent, tok.Expires, &tok, addr
	}
	return p, p.Check()
}

// SSHCert is the principal for a certificate on record logging in to the
// SSH endpoint from addr. It stands until the certificate expires or is
// revoked, while certificates are admitted. Verifying the certificate
// itself is the endpoint's job.
func (a *Authority) SSHCert(rec store.SSHCert, addr netip.Addr) (Principal, error) {
	p := Principal{Actor: audit.Actor{Name: rec.KeyID, Kind: KindSSHCert, Via: audit.ViaSSH, Addr: addr.Unmap().String()},
		Until: rec.Expires, auth: a}
	p.cred = func() error {
		if err := a.admits(true); err != nil {
			return err
		}
		if cur, err := a.Store.GetSSHCert(rec.Serial); err != nil || !cur.Live(a.now()) {
			return refuse(ErrGone, "certificate expired or revoked")
		}
		return nil
	}
	return p, p.Check()
}

// Allow checks that p may do act now. It returns the connection and p
// held to act: its Check asks the same question again, and for a service
// also that the service still ends where it does now. When it refuses, p
// comes back as it was, for the record of what was tried.
func (a *Authority) Allow(p Principal, act Action) (Principal, store.Connection, error) {
	held := p
	held.auth, held.act, held.was = a, act, nil
	conn, err := a.permits(&held, act)
	if err != nil {
		return p, conn, err
	}
	if svc, ok := conn.Services[act.Service]; ok {
		held.was = &svc
	}
	return held, conn, nil
}

// stands checks that p's credential is still accepted. It returns the
// agent token p acts as, as it is now, or nil for anyone else.
func (a *Authority) stands(p *Principal) (*store.Token, error) {
	if p.cred != nil {
		if err := p.cred(); err != nil {
			return nil, err
		}
	}
	if p.agent == nil {
		return nil, nil
	}
	cur, err := a.Store.CurrentToken(*p.agent)
	if err != nil {
		return nil, refuse(ErrGone, "token revoked, replaced or expired")
	}
	if !cur.AllowsAddr(p.addr) {
		return nil, refuse(ErrGone, "address not allowed")
	}
	return &cur, nil
}

// permits is the one check: may p do act right now? A zero act asks only
// whether the credential stands.
func (a *Authority) permits(p *Principal, act Action) (store.Connection, error) {
	var none store.Connection
	tok, err := a.stands(p)
	if err != nil || act == (Action{}) {
		return none, err
	}
	if act.Database != (store.DatabaseRef{}) {
		db, err := a.database(p, tok, act)
		if err == nil && p.db != nil && !db.same(p.db) {
			err = refuse(ErrGone, "the database, or the tables allowed of it, changed")
		}
		return db.Conn, err
	}
	conn, err := a.Store.GetConnection(act.Connection)
	if err != nil {
		return none, refuse(ErrNoDest, "no such connection")
	}
	if p.grant != nil && !p.grant.covers(act) {
		return none, refuse(ErrScope, "the grant is for something else")
	}
	if why := offers(&conn, act, p.was); why != "" {
		return none, refuse(ErrNoDest, why)
	}
	if tok != nil {
		if why := covers(tok, &conn, act); why != "" {
			return none, refuse(ErrScope, why)
		}
	}
	return conn, nil
}

// offers says why conn does not offer what act asks for, or "".
func offers(conn *store.Connection, act Action, was *store.Service) string {
	switch {
	case act.Reach:
		if !conn.HasTunnels() && (!act.Shell || !conn.AllowShell) {
			return "connection has no tunnel ports or services, and no shells"
		}
	case act.Shell:
		if !conn.AllowShell {
			return "connection does not allow shells"
		}
	case act.Service != "":
		now, ok := conn.Services[act.Service]
		if !ok {
			return "connection has no such service"
		}
		if was != nil && (now.Port != was.Port || now.Socket != was.Socket || now.Script != was.Script) {
			return "the service now ends somewhere else"
		}
	default:
		if !conn.AllowsLoopbackPort(act.Port) {
			return "port is not one of the connection's tunnel ports"
		}
	}
	return ""
}

// covers says why tok's scope does not cover act on conn, or "".
func covers(tok *store.Token, conn *store.Connection, act Action) string {
	switch {
	case !tok.AllowsConnection(conn):
		return "token does not reach this connection"
	case act.Reach:
		if act.Shell && tok.AllowsShell(conn) {
			return ""
		}
		for name := range conn.Services {
			if tok.AllowsService(conn, name) {
				return ""
			}
		}
		if !slices.ContainsFunc(conn.TunnelPorts, func(p int) bool { return tok.AllowsTunnel(conn, p) }) {
			return "token has nothing it may use on this connection"
		}
	case act.Shell:
		if !tok.AllowsShell(conn) {
			return "token does not allow shells"
		}
	case act.Service != "":
		if !tok.AllowsService(conn, act.Service) {
			return "token does not list this service"
		}
	default:
		if !tok.AllowsPort(conn, act.Port) {
			return "token does not list this port"
		}
	}
	return ""
}
