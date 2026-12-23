package database

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/jlrickert/siphon/engine"
	"github.com/jlrickert/siphon/login"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
)

// target is how siphon is told of a database: enough to plan with, and
// neither where it is nor its password. The connector knows those by the
// target's name.
func target(db access.Database) engine.Target {
	d := db.Server
	return engine.Target{
		Name: db.Ref().String(), Kind: engine.Kind(d.Engine), User: d.User, Database: db.Name,
		Address: engine.Address{Host: db.Conn.Host + "/" + d.Host, Port: d.Port},
		Policy:  engine.Policy{ReadOnly: d.ReadOnly},
	}
}

// connector makes the links of one operation. It is the only thing that
// opens a server's password, and gives it to nobody: what it hands out
// is a socket, in a directory of its own, on which airlockd has already
// logged in.
type connector struct {
	store *store.Store
	vault *vault.State
	dial  transport.Dialer
	dbs   map[string]access.Database
}

var _ engine.Connector = (*connector)(nil)

// Connect implements engine.Connector.
func (c *connector) Connect(ctx context.Context, t engine.Target, need engine.Need) (engine.Link, error) {
	db, ok := c.dbs[t.Name]
	if !ok {
		return nil, fmt.Errorf("database %q is not part of this operation", t.Name)
	}
	d := db.Server
	handshake, err := login.For(engine.Kind(d.Engine))
	if err != nil {
		return nil, err
	}
	secure, err := serverTLS(d)
	if err != nil {
		return nil, err
	}
	keys, err := c.vault.Keyring()
	if err != nil {
		return nil, err
	}
	password, err := c.store.DatabasePassword(d, keys)
	if err != nil {
		return nil, err
	}
	// Reach the server once before anything is served, so one that cannot
	// be reached says so itself, and not as a dropped login.
	first, err := c.reach(ctx, db)
	if err != nil {
		clear(password)
		return nil, err
	}
	l, err := newLink(ctx, need, d.User)
	if err != nil {
		_ = first.Close()
		clear(password)
		return nil, err
	}
	spare, dialed := make(chan net.Conn, 1), time.Now()
	spare <- first
	server := login.Server{User: d.User, Password: password, Database: need.Database, TLS: secure, Plain: d.TLS == store.TLSPlain, Compress: d.Compress,
		Dial: func(ctx context.Context) (net.Conn, error) {
			select {
			case conn := <-spare:
				// A server waits only so long for a login to begin.
				if time.Since(dialed) < spareFor {
					return conn, nil
				}
				_ = conn.Close()
			default:
			}
			return c.reach(ctx, db)
		}}
	serving, stop := context.WithCancel(context.Background())
	done := make(chan struct{})
	l.stop = func() {
		stop()
		<-done
	}
	go func() {
		defer close(done)
		login.Serve(serving, l.ln, handshake, server, l.failed)
		clear(password)
		select {
		case conn := <-spare:
			_ = conn.Close()
		default:
		}
	}()
	return l, nil
}

// directTime is how long a server airlockd connects to itself has to
// answer.
const directTime = 15 * time.Second

// reach connects to a database's server: through the connection it is on,
// or from here.
func (c *connector) reach(ctx context.Context, db access.Database) (net.Conn, error) {
	d := db.Server
	if !d.Direct() {
		return c.dial.Dial(ctx, db.Conn, transport.Dest{Host: d.Host, Port: d.Port})
	}
	conn, err := (&net.Dialer{Timeout: directTime}).DialContext(ctx, "tcp", net.JoinHostPort(d.Host, strconv.Itoa(d.Port)))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
	}
	return conn, nil
}

// serverTLS is the TLS that must be spoken to a server airlockd connects
// to itself, or nil when none must.
func serverTLS(d store.DatabaseServer) (*tls.Config, error) {
	if !d.Direct() || d.TLS == store.TLSPlain {
		return nil, nil
	}
	out := &tls.Config{ServerName: d.Host, MinVersion: tls.VersionTLS12}
	if d.TLS == store.TLSUnverified {
		out.InsecureSkipVerify = true //nolint:gosec // the owner chose it for this server
		return out, nil
	}
	if d.CA != "" {
		out.RootCAs = x509.NewCertPool()
		if !out.RootCAs.AppendCertsFromPEM([]byte(d.CA)) {
			return nil, fmt.Errorf("the CA of database server %s cannot be read", d.Name)
		}
	}
	return out, nil
}

// spareFor is how long the connection that proved the server reachable
// may still be used.
const spareFor = 5 * time.Second

// link is a socket to one database, logged in.
type link struct {
	dir, socket string
	user        string
	need        engine.Need
	ln          net.Listener
	stop        func()

	once sync.Once
	mu   sync.Mutex
	last error
}

// socketRoot is where sockets go. Their paths must be short: the default
// temporary directory of a Mac is not.
func socketRoot() string {
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		return "/tmp"
	}
	return os.TempDir()
}

func newLink(ctx context.Context, need engine.Need, user string) (*link, error) {
	name := need.ToolSocket
	if name == "" {
		name = "db.sock"
	}
	if filepath.Base(name) != name {
		return nil, fmt.Errorf("%q cannot name a socket", name)
	}
	dir, err := os.MkdirTemp(socketRoot(), "airlock-db-") // 0700
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	ln, err := (&net.ListenConfig{}).Listen(ctx, "unix", path)
	if err == nil {
		if err = os.Chmod(path, 0o600); err != nil {
			_ = ln.Close()
		}
	}
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &link{dir: dir, socket: path, user: user, need: need, ln: ln}, nil
}

func (l *link) failed(err error) {
	if errors.Is(err, net.ErrClosed) {
		return
	}
	l.mu.Lock()
	l.last = err
	l.mu.Unlock()
}

// Dial implements engine.Link.
func (l *link) Dial(ctx context.Context) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", l.socket)
}

// Login implements engine.Link: the far end has logged in already.
func (l *link) Login() engine.Login {
	return engine.Login{User: l.user, Preauthenticated: true}
}

// Tools implements engine.Link.
func (l *link) Tools() engine.ToolAccess {
	if !l.need.Tools {
		return engine.ToolAccess{}
	}
	return engine.ToolAccess{Socket: l.socket, Database: l.need.Database, Login: l.Login()}
}

// Diagnostic implements engine.Link: why the last login failed.
func (l *link) Diagnostic() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		return ""
	}
	// Less what the handshake was doing: the client was told the rest, and
	// siphon says once what it finds in both.
	if inner := errors.Unwrap(l.last); inner != nil {
		return inner.Error()
	}
	return l.last.Error()
}

// Close implements engine.Link. It returns once every connection is gone.
func (l *link) Close() error {
	var err error
	l.once.Do(func() {
		l.stop()
		err = os.RemoveAll(l.dir)
	})
	return err
}
