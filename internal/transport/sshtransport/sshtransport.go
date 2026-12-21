// Package sshtransport reaches servers over SSH with credentials from the
// vault, places the airlock-runner (kept or ephemeral) and runs requests.
// In runner mode none it places nothing and runs scripts with the server's
// own shell tools (shell.go).
//
// It never modifies authorized_keys or anything outside the runner's own
// paths: ~/.airlock/ in kept mode and ~/.airlock-run-<nonce>/ in ephemeral
// mode.
package sshtransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/runnerbin"
	"github.com/jlrickert/airlock/internal/sshca"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

// Config configures a Transport.
type Config struct {
	Store *store.Store
	Vault *vault.State
	// Runner returns the runner binary for an architecture. Default:
	// runnerbin.Get.
	Runner func(arch string) (runnerbin.Binary, error)
	// DialTimeout bounds TCP connect plus SSH handshake. Default 10s.
	DialTimeout time.Duration
	// IdleTimeout closes pooled connections unused for this long. Default 5m.
	IdleTimeout time.Duration
	// BreakerFor is how long an authentication failure blocks a
	// connection. Zero means until reset by hand.
	BreakerFor time.Duration
	// MaxResponse bounds the runner's JSON response. Default 64 MiB.
	MaxResponse int
	// TunnelLanes is how many SSH channels, each on its own pooled
	// connection, carry one port or socket tunnel on a connection with a
	// runner. One channel moves at most 2 MiB a round trip; lanes add up.
	// 0 or 1: one channel, as on connections without a runner.
	TunnelLanes int
	Log         *slog.Logger
}

// Transport is an SSH transport with a per-connection client pool.
type Transport struct {
	cfg Config

	mu      sync.Mutex
	clients map[string]*client
	dialing map[string]*dialCall
	stop    chan struct{}
	stopped sync.Once
}

type client struct {
	c        *ssh.Client
	stamp    string
	arch     string
	mu       sync.Mutex
	lastUsed time.Time
	inUse    int
	// shell is runner mode none's setup, under mu.
	shell shellState
	// relay joins striped tunnels' lanes on the server; relayErr says why
	// it could not start, so tunnels on this client use one channel.
	relayMu  sync.Mutex
	relay    *relayProc
	relayErr error
}

type dialCall struct {
	done chan struct{}
	cl   *client
	err  error
}

var (
	_ transport.Transport = (*Transport)(nil)
	_ transport.Lanes     = (*tunnelConn)(nil)
)

// New returns a Transport. Call Close to drop pooled connections.
func New(cfg Config) *Transport {
	if cfg.Runner == nil {
		cfg.Runner = runnerbin.Get
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.MaxResponse == 0 {
		cfg.MaxResponse = 64 << 20
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	t := &Transport{cfg: cfg, clients: map[string]*client{}, dialing: map[string]*dialCall{}, stop: make(chan struct{})}
	go t.reap()
	return t
}

// Close closes every pooled connection.
func (t *Transport) Close() {
	t.stopped.Do(func() { close(t.stop) })
	t.mu.Lock()
	defer t.mu.Unlock()
	for name, cl := range t.clients {
		_ = cl.c.Close()
		delete(t.clients, name)
	}
}

func (t *Transport) reap() {
	tick := time.NewTicker(t.cfg.IdleTimeout / 4)
	defer tick.Stop()
	for {
		select {
		case <-t.stop:
			return
		case <-tick.C:
		}
		t.mu.Lock()
		for name, cl := range t.clients {
			cl.mu.Lock()
			idle := cl.inUse == 0 && time.Since(cl.lastUsed) > t.cfg.IdleTimeout
			cl.mu.Unlock()
			if idle {
				_ = cl.c.Close()
				delete(t.clients, name)
			}
		}
		t.mu.Unlock()
	}
}

// stamp identifies the settings a pooled client was made with; any change
// means a new login.
func stamp(conn store.Connection, cred store.Credential) string {
	parts := []string{conn.Host, strconv.Itoa(conn.Port), conn.User, conn.HostKey,
		cred.Name, cred.Updated.UTC().Format(time.RFC3339Nano)}
	if cred.Kind == store.CredentialSSHCA {
		// What a login's certificate permits follows the connection.
		parts = append(parts, strconv.FormatBool(conn.HasTunnels()), strconv.FormatBool(conn.AllowShell))
	}
	return strings.Join(parts, "\x00")
}

// tunnelPool is appended to a connection's name for the pool key of its
// tunnel client, kept apart from the client that runs tools so a large
// transfer never slows tool calls.
const tunnelPool = "\x00tunnel"

// acquire returns a logged-in client for the connection, dialing if needed.
// Call release when done.
func (t *Transport) acquire(ctx context.Context, conn store.Connection) (*client, error) {
	return t.acquireKey(ctx, conn, conn.Name)
}

// acquireKey is acquire for the pool entry key.
func (t *Transport) acquireKey(ctx context.Context, conn store.Connection, key string) (*client, error) {
	if _, open, err := t.cfg.Store.OpenBreaker(conn.Name); err != nil {
		return nil, err
	} else if open {
		return nil, transport.ErrBreaker
	}
	cred, err := t.cfg.Store.GetCredential(conn.Credential)
	if err != nil {
		return nil, err
	}
	st := stamp(conn, cred)

	for {
		t.mu.Lock()
		if cl := t.clients[key]; cl != nil {
			if cl.stamp == st {
				cl.mu.Lock()
				cl.inUse++
				cl.lastUsed = time.Now()
				cl.mu.Unlock()
				t.mu.Unlock()
				return cl, nil
			}
			_ = cl.c.Close()
			delete(t.clients, key)
		}
		if d := t.dialing[key]; d != nil {
			t.mu.Unlock()
			select {
			case <-d.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if d.err != nil {
				return nil, d.err
			}
			continue
		}
		d := &dialCall{done: make(chan struct{})}
		t.dialing[key] = d
		t.mu.Unlock()

		d.cl, d.err = t.dial(ctx, conn, st)
		t.mu.Lock()
		delete(t.dialing, key)
		if d.err == nil {
			t.clients[key] = d.cl
			go t.watch(key, d.cl)
		}
		t.mu.Unlock()
		close(d.done)
		// dial hands the new client out already counted as in use.
		return d.cl, d.err
	}
}

// watch drops a pooled client once its connection ends.
func (t *Transport) watch(name string, cl *client) {
	_ = cl.c.Wait()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.clients[name] == cl {
		delete(t.clients, name)
	}
}

func (t *Transport) release(cl *client) {
	cl.mu.Lock()
	defer cl.mu.Unlock()
	cl.inUse--
	cl.lastUsed = time.Now()
}

func (t *Transport) dial(ctx context.Context, conn store.Connection, st string) (*client, error) {
	if strings.TrimSpace(conn.HostKey) == "" {
		return nil, fmt.Errorf("%w: no host key pinned for %s", transport.ErrHostKey, conn.Name)
	}
	pinned, _, _, _, err := ssh.ParseAuthorizedKey([]byte(conn.HostKey))
	if err != nil {
		return nil, fmt.Errorf("%w: pinned key unreadable: %w", transport.ErrHostKey, err)
	}
	k, err := t.cfg.Vault.Keyring()
	if err != nil {
		return nil, err
	}
	cred, secret, err := t.cfg.Store.CredentialSecret(conn.Credential, k)
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	var auth ssh.AuthMethod
	switch cred.Kind {
	case store.CredentialSSHKey:
		signer, err := sshkey.Signer(secret)
		if err != nil {
			return nil, fmt.Errorf("credential %s: %w", cred.Name, err)
		}
		auth = ssh.PublicKeys(signer)
	case store.CredentialPassword:
		auth = ssh.Password(string(secret))
	case store.CredentialSSHCA:
		// A key made for this login alone, with a certificate that lasts
		// minutes: it only has to outlast the handshake. The key ID lets
		// the server's sshd log be matched to this login.
		ca, err := sshkey.Signer(secret)
		if err != nil {
			return nil, fmt.Errorf("credential %s: %w", cred.Name, err)
		}
		req := sshca.Request{KeyID: "airlock:" + conn.Name + ":" + sshca.Nonce(), Principals: []string{conn.User},
			Now: time.Now(), TTL: cred.TTL(), SourceAddresses: cred.SourcePrefixes()}
		if conn.HasTunnels() {
			req.Extensions = append(req.Extensions, sshca.PermitPortForwarding)
		}
		if conn.AllowShell {
			req.Extensions = append(req.Extensions, sshca.PermitPTY)
		}
		signer, cert, err := sshca.Ephemeral(ca, req)
		if err != nil {
			return nil, fmt.Errorf("credential %s: %w", cred.Name, err)
		}
		t.cfg.Log.Info("certificate login", "connection", conn.Name, "credential", cred.Name, "key_id", cert.KeyId,
			"expires", sshca.Expires(cert))
		auth = ssh.PublicKeys(signer)
	default:
		return nil, fmt.Errorf("credential %s: unknown kind %q", cred.Name, cred.Kind)
	}

	mismatch := false
	cfg := &ssh.ClientConfig{
		User: conn.User,
		Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if !bytes.Equal(key.Marshal(), pinned.Marshal()) {
				mismatch = true
				return transport.ErrHostKey
			}
			return nil
		},
		HostKeyAlgorithms: hostKeyAlgorithms(pinned.Type()),
		ClientVersion:     "SSH-2.0-airlock",
		Timeout:           t.cfg.DialTimeout,
	}
	addr := net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))

	var c *ssh.Client
	for attempt := 0; ; attempt++ {
		c, err = dialSSH(ctx, addr, cfg, t.cfg.DialTimeout)
		if err == nil {
			break
		}
		switch {
		case mismatch:
			return nil, fmt.Errorf("%w: %s presented a different host key", transport.ErrHostKey, conn.Name)
		case isAuthError(err):
			b, first, berr := t.cfg.Store.TripBreaker(conn.Name, "authentication failed", t.cfg.BreakerFor)
			if berr == nil && first {
				t.cfg.Log.Warn("breaker tripped", "connection", conn.Name, "until", b.Until)
			}
			return nil, fmt.Errorf("%w: %w", transport.ErrAuth, err)
		case isTimeout(err) && attempt == 0 && ctx.Err() == nil:
			continue // one retry on a dial timeout
		default:
			return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
		}
	}

	cl := &client{c: c, stamp: st, lastUsed: time.Now(), inUse: 1}
	r, err := run(ctx, c, cmdArch, nil, 256)
	if err != nil || r.exit != 0 {
		_ = c.Close()
		return nil, fmt.Errorf("%w: detect architecture: %w", transport.ErrRunner, errOrExit(err, r))
	}
	if cl.arch, err = runnerbin.Arch(string(r.stdout)); err != nil {
		if conn.RunnerMode != store.RunnerNone {
			_ = c.Close()
			return nil, fmt.Errorf("%w: %w", transport.ErrRunner, err)
		}
		// Without a runner any architecture will do.
		cl.arch = strings.TrimSpace(string(r.stdout))
	}
	if conn.Arch != cl.arch {
		_ = t.cfg.Store.SetConnectionArch(conn.Name, cl.arch)
	}
	if conn.RunnerMode == store.RunnerEphemeral {
		// Sweep folders left by ephemeral runners that never started.
		if _, err := run(ctx, c, cmdSweep, nil, 4096); err != nil {
			t.cfg.Log.Debug("sweep failed", "connection", conn.Name, "err", err)
		}
	}
	return cl, nil
}

func dialSSH(ctx context.Context, addr string, cfg *ssh.ClientConfig, timeout time.Duration) (*ssh.Client, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	nc, err := (&net.Dialer{}).DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	deadline, _ := dctx.Deadline()
	_ = nc.SetDeadline(deadline)
	sc, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	_ = nc.SetDeadline(time.Time{})
	return ssh.NewClient(sc, chans, reqs), nil
}

func hostKeyAlgorithms(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{keyType}
}

func isAuthError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "unable to authenticate")
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded)
}

func errOrExit(err error, r result) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("exit %d: %s", r.exit, bytes.TrimSpace(r.stderr))
}

// place makes sure a runner is on the server and returns the command that
// starts it, a cleanup for ephemeral uploads that never ran, and a status.
func (t *Transport) place(ctx context.Context, conn store.Connection, cl *client) (cmd string, cleanup func(), status, sum string, err error) {
	bin, err := t.cfg.Runner(cl.arch)
	if err != nil {
		return "", nil, "", "", fmt.Errorf("%w: %w", transport.ErrRunner, err)
	}
	nonce := newNonce()
	if conn.RunnerMode == store.RunnerEphemeral {
		r, err := run(ctx, cl.c, withNonce(tmplEphUpload, nonce), bin.Data, 4096)
		discard := func() {
			dctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = run(dctx, cl.c, withNonce(tmplEphDiscard, nonce), nil, 4096)
		}
		if err != nil || r.exit != 0 {
			discard()
			return "", nil, "", "", fmt.Errorf("%w: upload: %w", transport.ErrRunner, errOrExit(err, r))
		}
		if got := parseSum(r.stdout); got != bin.SHA256 {
			discard()
			return "", nil, "", "", fmt.Errorf("%w: uploaded runner hash %q does not match", transport.ErrRunner, got)
		}
		return withNonce(tmplEphExec, nonce), discard, wire.RunnerUploaded, bin.SHA256, nil
	}

	r, err := run(ctx, cl.c, cmdKeptHash, nil, 4096)
	if err != nil {
		return "", nil, "", "", fmt.Errorf("%w: check runner: %w", transport.ErrRunner, err)
	}
	have := ""
	if r.exit == 0 {
		have = parseSum(r.stdout)
	}
	if have == bin.SHA256 {
		return cmdKeptExec, nil, wire.RunnerCurrent, bin.SHA256, nil
	}
	status = wire.RunnerInstalled
	if have != "" {
		status = wire.RunnerReplaced
	}
	r, err = run(ctx, cl.c, withNonce(tmplKeptUpload, nonce), bin.Data, 4096)
	if err != nil || r.exit != 0 || parseSum(r.stdout) != bin.SHA256 {
		_, _ = run(ctx, cl.c, withNonce(tmplKeptDiscard, nonce), nil, 4096)
		if err == nil && r.exit == 0 {
			err = fmt.Errorf("uploaded runner hash %q does not match", parseSum(r.stdout))
		}
		return "", nil, "", "", fmt.Errorf("%w: upload: %w", transport.ErrRunner, errOrExit(err, r))
	}
	r, err = run(ctx, cl.c, withNonce(tmplKeptCommit, nonce), nil, 4096)
	if err != nil || r.exit != 0 {
		_, _ = run(ctx, cl.c, withNonce(tmplKeptDiscard, nonce), nil, 4096)
		return "", nil, "", "", fmt.Errorf("%w: install: %w", transport.ErrRunner, errOrExit(err, r))
	}
	t.cfg.Log.Info("runner "+status, "connection", conn.Name, "sha256", bin.SHA256)
	return cmdKeptExec, nil, status, bin.SHA256, nil
}

// call places the runner and sends it one request. In ephemeral mode any
// failure after the upload removes the upload folder; normally the runner
// has already removed it.
func (t *Transport) call(ctx context.Context, conn store.Connection, req protocol.Request) (resp protocol.Response, cl *client, status, sum string, err error) {
	cl, err = t.acquire(ctx, conn)
	if err != nil {
		return resp, nil, "", "", err
	}
	defer t.release(cl)
	cmd, cleanup, status, sum, err := t.place(ctx, conn, cl)
	if err != nil {
		return resp, cl, "", "", err
	}
	defer func() {
		if err != nil && cleanup != nil {
			cleanup()
		}
	}()
	body, err := protocol.EncodeRequest(req)
	if err != nil {
		return resp, cl, status, sum, err
	}
	r, err := run(ctx, cl.c, cmd, body, t.cfg.MaxResponse)
	if err != nil {
		return resp, cl, status, sum, fmt.Errorf("%w: %w", transport.ErrRunner, err)
	}
	if r.overflow {
		return resp, cl, status, sum, fmt.Errorf("%w: response larger than %d bytes", transport.ErrRunner, t.cfg.MaxResponse)
	}
	if err = json.Unmarshal(r.stdout, &resp); err != nil || resp.V != protocol.Version {
		return protocol.Response{}, cl, status, sum, fmt.Errorf("%w: exit %d, unreadable response: %s", transport.ErrRunner, r.exit, bytes.TrimSpace(r.stderr))
	}
	return resp, cl, status, sum, nil
}

// Run implements transport.Runner.
// The connection's secrets go to the script, and their values are
// redacted from everything that comes back.
func (t *Transport) Run(ctx context.Context, conn store.Connection, req protocol.Request) (resp protocol.Response, err error) {
	req, red, err := t.withSecrets(conn, req)
	if err != nil {
		return protocol.Response{}, err
	}
	if conn.RunnerMode == store.RunnerNone {
		resp, err = t.runShell(ctx, conn, req)
	} else {
		resp, _, _, _, err = t.call(ctx, conn, req)
	}
	return red.response(resp), red.err(err)
}

// Test implements transport.Admin.
func (t *Transport) Test(ctx context.Context, conn store.Connection) (wire.TestReport, error) {
	if conn.RunnerMode == store.RunnerNone {
		return t.testShell(ctx, conn)
	}
	start := time.Now()
	resp, cl, status, sum, err := t.call(ctx, conn, protocol.Request{Op: protocol.OpProbe, RequestID: "test"})
	rep := wire.TestReport{Connection: conn.Name, RunnerMode: conn.RunnerMode, RunnerStatus: status, RunnerSHA256: sum}
	if cl != nil {
		rep.Arch = cl.arch
	}
	rep.Probe = resp.Probe
	rep.DurationMS = time.Since(start).Milliseconds()
	if err == nil && !resp.OK {
		err = fmt.Errorf("%w: probe refused: %v", transport.ErrRunner, resp.Error)
	}
	return rep, err
}

// Uninstall implements transport.Admin.
func (t *Transport) Uninstall(ctx context.Context, conn store.Connection) error {
	cl, err := t.acquire(ctx, conn)
	if err != nil {
		return err
	}
	defer t.release(cl)
	t.stopRelay(conn.Name)
	r, err := run(ctx, cl.c, cmdUninstall, nil, 4096)
	if err != nil || r.exit != 0 {
		return fmt.Errorf("%w: uninstall: %w", transport.ErrRunner, errOrExit(err, r))
	}
	return nil
}

// Dial implements transport.Dialer. Tunnels share one client per
// connection, separate from tool runs; each tunnel is its own SSH channel.
// The client stays in the pool while any tunnel is open.
func (t *Transport) Dial(ctx context.Context, conn store.Connection, to transport.Dest) (net.Conn, error) {
	network, addr, what := "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(to.Port)), to.String()
	if to.Socket != "" {
		network, addr = "unix", to.Socket
	}
	cl, err := t.acquireKey(ctx, conn, conn.Name+tunnelPool)
	if err != nil {
		return nil, err
	}
	if t.cfg.TunnelLanes > 1 && conn.RunnerMode != store.RunnerNone {
		if c, ok, err := t.dialLanes(ctx, conn, cl, network, addr, what); ok {
			if err != nil {
				t.release(cl)
			}
			return c, err
		}
	}
	c, err := cl.c.DialContext(ctx, network, addr)
	if err != nil {
		t.release(cl)
		var oe *ssh.OpenChannelError
		if errors.As(err, &oe) {
			return nil, fmt.Errorf("%w: %s %s: %w", transport.ErrTunnel, conn.Name, what, err)
		}
		return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
	}
	return &tunnelConn{Conn: c, done: func() { t.release(cl) }}, nil
}

// tunnelConn releases its pooled clients once closed.
type tunnelConn struct {
	net.Conn
	once sync.Once
	done func()
	// lanes is how many channels carry it; 0 means one.
	lanes int
}

// Lanes implements transport.Lanes.
func (c *tunnelConn) Lanes() int { return max(c.lanes, 1) }

func (c *tunnelConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.done)
	return err
}

// CloseWrite sends EOF on the channel; the server's sshd then half-closes
// its socket to the service.
func (c *tunnelConn) CloseWrite() error {
	if cw, ok := c.Conn.(wire.CloseWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

// FetchHostKey connects to a server only far enough to read its host key.
func FetchHostKey(ctx context.Context, host string, port int, timeout time.Duration) (ssh.PublicKey, error) {
	var got ssh.PublicKey
	errStop := errors.New("host key read")
	cfg := &ssh.ClientConfig{
		User: "airlock",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got = key
			return errStop
		},
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
		ClientVersion: "SSH-2.0-airlock",
		Timeout:       timeout,
	}
	_, err := dialSSH(ctx, net.JoinHostPort(host, strconv.Itoa(port)), cfg, timeout)
	if got != nil {
		return got, nil
	}
	if err == nil {
		err = errors.New("server sent no host key")
	}
	return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
}
