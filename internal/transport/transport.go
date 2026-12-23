// Package transport defines how airlockd reaches a connection's server and
// runs the airlock-runner there.
package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Errors a transport returns, checked with errors.Is. The wrapped detail
// is for the audit log only; agents see a neutral code.
var (
	// ErrUnreachable: the server could not be reached.
	ErrUnreachable = errors.New("server unreachable")
	// ErrAuth: the server refused the stored credential. It trips the
	// connection's breaker.
	ErrAuth = errors.New("authentication failed")
	// ErrHostKey: the server's host key does not match the pinned key, or
	// no key is pinned.
	ErrHostKey = errors.New("host key mismatch")
	// ErrBreaker: the connection's breaker is open.
	ErrBreaker = errors.New("connection breaker open")
	// ErrRunner: placing or running the runner failed.
	ErrRunner = errors.New("runner failed")
	// ErrTunnel: the server refused to connect a tunnel to the port
	// (nothing listening, or forwarding disabled in its sshd).
	ErrTunnel = errors.New("tunnel refused")
)

// Neutral is what an agent is told when its target cannot be reached:
// nothing about hosts, users or why.
const Neutral = "the target is unavailable"

// Detail explains to the owner why a server could not be reached.
func Detail(err error) string {
	switch {
	case errors.Is(err, ErrTunnel):
		return "the server refused the port or socket: is anything listening there, and does its sshd allow forwarding?"
	case errors.Is(err, vault.ErrSealed):
		return "the vault is sealed; unlock it first"
	case errors.Is(err, ErrBreaker):
		return "the connection is blocked after a rejected login; see airlock connection unblock"
	default:
		return err.Error()
	}
}

// Transport is everything airlockd does on a connection's server. Each
// part of airlockd takes only the role it uses.
type Transport interface {
	Runner
	Dialer
	SessionOpener
	Admin
}

// Runner runs tools.
type Runner interface {
	// Run sends one request to the runner on the connection's server.
	Run(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error)
}

// Dialer carries tunnels.
type Dialer interface {
	// Dial connects to a destination as seen from the connection's
	// server. The caller checks that the connection allows it and must
	// Close the returned connection, which may implement Lanes.
	Dial(ctx context.Context, conn store.Connection, to Dest) (net.Conn, error)
	// OpenStream runs a stream script on the connection's server with its
	// stdin and stdout as the returned stream. The caller must Close the
	// stream.
	OpenStream(ctx context.Context, conn store.Connection, req protocol.Request) (Stream, error)
}

// Dest is where a tunnel ends on the server: a unix socket when Socket
// is set, and otherwise Port on 127.0.0.1, or on Host. Only a database
// the owner put on another machine than its connection's has a Host: no
// client names one.
type Dest struct {
	Host   string
	Port   int
	Socket string
}

// Addr is the network and address of the destination, as the server dials
// it.
func (d Dest) Addr() (network, addr string) {
	if d.Socket != "" {
		return "unix", d.Socket
	}
	host := d.Host
	if host == "" {
		host = "127.0.0.1"
	}
	return "tcp", net.JoinHostPort(host, strconv.Itoa(d.Port))
}

// OnServer reports whether the destination is on the server itself, where
// the runner may carry it: the runner dials nothing else.
func (d Dest) OnServer() bool {
	if d.Socket != "" || d.Host == "" {
		return true
	}
	a, err := netip.ParseAddr(d.Host)
	return err == nil && a.IsLoopback()
}

func (d Dest) String() string {
	switch {
	case d.Socket != "":
		return "socket " + d.Socket
	case d.Host != "":
		_, addr := d.Addr()
		return addr
	}
	return "port " + strconv.Itoa(d.Port)
}

// Lanes is implemented by a tunnel's connection that is carried on
// several SSH channels.
type Lanes interface {
	Lanes() int
}

// BrokenStream is implemented by an error that ends a tunnel whose
// stream failed part way, so the client's connection is reset instead of
// closed as if the data were complete.
type BrokenStream interface {
	BrokenStream() bool
}

// SessionOpener starts shells.
type SessionOpener interface {
	// OpenSession starts a login shell or a command on the connection's
	// server, or a subsystem. The caller checks the connection allows shells,
	// reads Stdout and Stderr until EOF, and must Close the session.
	OpenSession(ctx context.Context, conn store.Connection, req SessionRequest) (Session, error)
}

// Admin is what the owner does to a connection's server.
type Admin interface {
	// Test logs in, places the runner and probes it.
	Test(ctx context.Context, conn store.Connection) (wire.TestReport, error)
	// Uninstall removes everything airlock placed in the account's home.
	Uninstall(ctx context.Context, conn store.Connection) error
}

// ScriptRequest is the request that runs a script on a connection: the
// interpreter is the connection's choice for the script's type, and the
// connection's variables go along. The caller adds what belongs to the
// one call.
func ScriptRequest(conn store.Connection, def spec.Definition, body []byte, params map[string]json.RawMessage) (protocol.Request, error) {
	interp, err := spec.ResolveInterpreter(def.WithDefaults(), conn.Interpreters)
	if err != nil {
		return protocol.Request{}, err
	}
	op := protocol.OpRun
	if def.Stream {
		op = protocol.OpStream
	}
	return protocol.Request{Op: op, Tool: &def, Interpreter: interp, Script: body, Params: params, Vars: conn.Vars}, nil
}

// Stream is a running stream script: writes go to its stdin, reads come
// from its stdout, CloseWrite ends its stdin and Close stops it.
type Stream interface {
	io.ReadWriteCloser
	wire.CloseWriter
	// Exit reports how the script ended and the tail of what it wrote to
	// stderr, for the audit log. It is meaningful once Read has returned
	// an error.
	Exit() (code int, stderr string)
}

// PTY asks for a terminal on the server.
type PTY struct {
	Term          string           `json:"term"`
	Width, Height int              `json:"-"`
	Modes         map[uint8]uint32 `json:"-"`
}

// SessionRequest says what a session runs: a login shell when Command
// is empty and so is Subsystem.
type SessionRequest struct {
	PTY       *PTY
	Command   string
	Subsystem string
	// Env is passed with SSH env requests; servers ignore names their
	// sshd does not accept.
	Env map[string]string
	// DropStartup drops what the account's startup files print before
	// Command runs, on both stdout and stderr. Only with Command and no
	// PTY.
	DropStartup bool
}

// Exit is how a session ended: an exit code, or a signal name.
type Exit struct {
	Code   int    `json:"code"`
	Signal string `json:"signal,omitempty"`
}

// Session is a running shell or command, or a subsystem.
type Session interface {
	Stdin() io.WriteCloser
	Stdout() io.Reader
	Stderr() io.Reader
	Resize(width, height int) error
	// Signal sends a signal by its SSH name (INT, TERM, KILL, ...).
	Signal(name string) error
	// Wait returns once the remote side has exited and its output has
	// been read.
	Wait() (Exit, error)
	Close() error
}
