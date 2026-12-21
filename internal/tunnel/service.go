// Package tunnel carries TCP connections to a server's loopback ports
// through airlockd: the shared pipe, and the HTTPS upgrade
// endpoint used by airlock tunnel open. Who may open what is package
// access's; what is open is in package live's registry.
package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// Defaults are the limits a zero field of Config.Limits takes.
var Defaults = live.Limits{PerConnection: 16, IdleTimeout: 30 * time.Minute, MaxDuration: 12 * time.Hour}

var (
	entryRe   = regexp.MustCompile(`^(stdio|port|listen [0-9A-Za-z.:\[\]%-]{1,80})$`)
	sessionRe = regexp.MustCompile(`^[a-z0-9]{8,32}$`)
)

// CleanEntry returns a client's entry claim if it has the expected
// shape ("stdio", "port" or "listen ADDR"), and "" otherwise.
func CleanEntry(s string) string {
	if entryRe.MatchString(s) {
		return s
	}
	return ""
}

// Request is where a tunnel goes on a connection: a loopback port.
type Request struct {
	Port int
	// Entry is where the client takes the bytes in ("stdio", "port",
	// "listen 127.0.0.1:15432"): what airlock tunnel open says. It is the
	// client's claim: shown, never used for access.
	Entry string
}

// Action is what a principal needs allowed to open the tunnel.
func (r Request) Action(connection string) access.Action {
	return access.Action{Connection: connection, Port: r.Port}
}

// ErrBusy means the connection already has its limit of tunnels.
var ErrBusy = errors.New("too many tunnels to this connection")

// Config configures a Service.
type Config struct {
	Store     *store.Store
	Transport transport.Dialer
	// Access checks the credentials presented at the HTTPS endpoint.
	Access *access.Authority
	// Live lists the open tunnels and ends them.
	Live *live.Registry
	// Audit receives tunnel_open and tunnel_close records.
	Audit  *audit.Log
	Log    *slog.Logger
	Limits live.Limits
}

// Service opens tunnels and pipes them.
type Service struct {
	cfg Config
}

// New returns a Service.
func New(cfg Config) *Service {
	cfg.Limits = cfg.Limits.Or(Defaults)
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.Live.Limit(live.Tunnel, cfg.Limits.PerConnection)
	return &Service{cfg: cfg}
}

// Limits returns the effective limits.
func (s *Service) Limits() live.Limits { return s.cfg.Limits }

// dest is where a tunnel goes on a connection: a bare loopback port.
type dest struct {
	port int
}

// audit records a tunnel opening (or being refused, with err) or closing.
func (s *Service) audit(typ string, who access.Principal, conn string, d dest, err error, extra ...any) {
	var attrs []any
	if d.port != 0 {
		attrs = append(attrs, "port", d.port)
	}
	if who.Grant != "" {
		attrs = append(attrs, "grant", who.Grant)
	}
	s.cfg.Audit.Record(audit.Event{Type: typ, Actor: who.Actor, Target: conn, Err: err, Attrs: append(attrs, extra...)})
}

// Refused records a tunnel refused before dialing.
func (s *Service) Refused(who access.Principal, conn string, req Request, why error) {
	s.audit(audit.TunnelOpen, who, conn, dest{port: req.Port}, why)
}

// Open takes a slot on the connection and connects to the port. The caller has had who allowed req.Action.
// Serve or Close the result.
func (s *Service) Open(ctx context.Context, who access.Principal, conn store.Connection, req Request) (*Tunnel, error) {
	d := dest{port: req.Port}
	dial := func(ctx context.Context) (io.ReadWriteCloser, error) {
		return s.cfg.Transport.Dial(ctx, conn, transport.Dest{Port: req.Port})
	}
	sess, ok := s.cfg.Live.Start(live.Tunnel, who, conn.Name)
	if !ok {
		s.audit(audit.TunnelOpen, who, conn.Name, d, ErrBusy)
		return nil, ErrBusy
	}
	remote, err := dial(ctx)
	if err != nil {
		sess.Close()
		s.audit(audit.TunnelOpen, who, conn.Name, d, err)
		return nil, err
	}
	lanes := 1
	if l, ok := remote.(transport.Lanes); ok {
		lanes = l.Lanes()
	}
	t := &Tunnel{s: s, id: newTunnelID(), who: who, conn: conn.Name, dest: d, entry: req.Entry, remote: remote,
		opened: time.Now(), live: sess, lanes: lanes}
	t.last.Store(t.opened.UnixNano())
	sess.Open(t.id, func() any { return t.info() })
	s.audit(audit.TunnelOpen, who, conn.Name, d, nil, "tunnel", t.id, "lanes", lanes)
	return t, nil
}

// TunnelPrefix starts every open tunnel's ID.
const TunnelPrefix = "tun_"

func newTunnelID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b) // crypto/rand.Read never fails
	return TunnelPrefix + hex.EncodeToString(b)
}

// Tunnel is an open connection to a server's port, waiting to be piped.
type Tunnel struct {
	s      *Service
	id     string
	who    access.Principal
	conn   string
	dest   dest
	entry  string
	remote io.ReadWriteCloser
	opened time.Time
	live   *live.Session
	once   sync.Once
	lanes  int

	up, down, last atomic.Int64
}

// ID names the tunnel in lists and audit records.
func (t *Tunnel) ID() string { return t.id }

func (t *Tunnel) info() wire.TunnelInfo {
	return wire.TunnelInfo{ID: t.id, Kind: t.who.Kind, Name: t.who.Name, Addr: t.who.Addr, Connection: t.conn,
		Port: t.dest.port,
		Via:  t.who.Via, Parent: t.who.Parent(), Entry: t.entry, Opened: t.opened, LastActive: time.Unix(0, t.last.Load()),
		Up: t.up.Load(), Down: t.down.Load(), Lanes: t.lanes}
}

// Serve pipes client to the server's port until either side ends, a
// limit is reached or the tunnel is ended, then closes both, frees the
// slot and audits. client is a hijacked HTTP connection or an SSH
// channel; either passes a half-close through if it implements
// wire.CloseWriter.
func (t *Tunnel) Serve(client io.ReadWriteCloser) Stats {
	l := t.s.cfg.Limits
	deadline := time.Now().Add(l.MaxDuration)
	if !t.who.Until.IsZero() && t.who.Until.Before(deadline) {
		deadline = t.who.Until
	}
	st := pipe(t.live.Context(), client, t.remote, pipeOpts{idle: l.IdleTimeout, deadline: deadline,
		up: &t.up, down: &t.down, last: &t.last})
	t.finish(st)
	return st
}

// Close abandons a tunnel that was never served.
func (t *Tunnel) Close() {
	_ = t.remote.Close()
	t.finish(Stats{Reason: live.ReasonClosed})
}

func (t *Tunnel) finish(st Stats) {
	t.once.Do(func() {
		t.live.Close()
		extra := []any{"tunnel", t.id, "bytes_up", st.Up, "bytes_down", st.Down,
			"duration_ms", st.Duration.Milliseconds(), "reason", st.Reason}
		t.s.audit(audit.TunnelClose, t.who, t.conn, t.dest, st.Err, extra...)
	})
}

// Detail explains a failure to open a tunnel to the owner. Agents are
// told transport.Neutral.
func Detail(err error) string {
	switch {
	case errors.Is(err, ErrBusy):
		return "too many tunnels to this connection (limit reached)"
	default:
		return transport.Detail(err)
	}
}
