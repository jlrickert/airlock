// Package sshd is airlockd's SSH endpoint for people. They log in with a
// public key they registered (airlock sshkey create) or a short-lived
// certificate airlockd issued for their key (airlock sshcert issue), as
// the user named after a connection. They may open direct-tcpip channels to localhost
// ports in that connection's tunnel_ports, which airlockd carries to
// 127.0.0.1:PORT on the server through its own SSH login; and, when the
// connection allows shells, sessions: a shell, a command or sftp, each
// recorded (package shell). There is no agent forwarding, X11 or remote
// forwarding.
package sshd

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/passwd"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/sshkey"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/tunnel"
	"github.com/jlrickert/airlock/internal/wire"
)

const (
	// handshakeTimeout bounds the SSH handshake and login.
	handshakeTimeout = 30 * time.Second
	// maxHandshakes bounds logins in progress, in all and per address
	// (per /64 for IPv6): failures are only counted once a login ends, so
	// parallel logins would otherwise all start with a clean slate.
	maxHandshakes        = 64
	maxHandshakesPerAddr = 4
)

// Config configures a Server.
type Config struct {
	Store *store.Store
	// Access decides what a key or certificate may log in to and open.
	Access *access.Authority
	// Live lists the logins and ends them.
	Live    *live.Registry
	Tunnels *tunnel.Service
	// Shells opens sessions on connections that allow shells; nil refuses
	// every session.
	Shells  *shell.Service
	HostKey ssh.Signer
	// AllowedCIDRs limits client addresses; empty allows any.
	AllowedCIDRs []netip.Prefix
	Log          *slog.Logger
	// Audit receives one ssh_login and one ssh_logout record for each
	// login; tunnels audit themselves, and so do shells.
	Audit *audit.Log
	// Limit slows failed logins per address; nil makes one.
	Limit *passwd.Limiter
	// CertsOnly refuses registered keys, leaving certificates the
	// endpoint's authority issued as the only way in.
	CertsOnly bool
	// Now is the clock for certificate validity (default time.Now).
	Now func() time.Time
}

// Server serves the endpoint.
type Server struct {
	cfg Config
	ssh *ssh.ServerConfig

	mu     sync.Mutex
	conns  map[*ssh.ServerConn]bool
	closed bool
	wg     sync.WaitGroup
	// shaking counts logins in progress by address key, and in all.
	shaking map[string]int
	shakes  int
}

// New returns a Server.
func New(cfg Config) *Server {
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Limit == nil {
		cfg.Limit = passwd.NewLimiter(nil)
	}
	s := &Server{cfg: cfg, conns: map[*ssh.ServerConn]bool{}, shaking: map[string]int{}}
	s.ssh = &ssh.ServerConfig{
		PublicKeyCallback: s.checkKey,
		ServerVersion:     "SSH-2.0-airlock",
		MaxAuthTries:      6,
	}
	s.ssh.AddHostKey(cfg.HostKey)
	return s
}

// Fingerprint is the host key's SHA-256 fingerprint, for people to check
// on first connect.
func (s *Server) Fingerprint() string { return ssh.FingerprintSHA256(s.cfg.HostKey.PublicKey()) }

// switches are the owner's switches; when they cannot be read, everything
// is off.
func (s *Server) switches() store.Switches {
	sw, _ := s.cfg.Store.Switches()
	return sw
}

// admitted is a login the endpoint let in: who it is, and what its
// ssh_login record says of the key.
type admitted struct {
	who access.Principal
	rec []any
}

// admittedKey is where checkKey leaves the admitted login for serveConn.
type admittedKey struct{}

// checkKey accepts a registered key, or a certificate the endpoint's
// authority issued, for a user that names a connection with something
// the key may use: a tunnel port or a service, or a shell. Every refusal
// looks the same.
func (s *Server) checkKey(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
	ap, err := netip.ParseAddrPort(meta.RemoteAddr().String())
	if err != nil {
		return nil, errors.New("no client address")
	}
	var adm admitted
	var critical map[string]string
	if cert, ok := key.(*ssh.Certificate); ok {
		rec, err := s.checkCert(meta, cert)
		if err != nil {
			return nil, errors.New("certificate not accepted")
		}
		if adm.who, err = s.cfg.Access.SSHCert(rec, ap.Addr()); err != nil {
			return nil, errors.New("certificate not accepted")
		}
		adm.rec = []any{"key", rec.KeyID, "fingerprint", rec.Fingerprint, "serial", rec.Serial, "expires", rec.Expires}
		// The library enforces source-address from what is returned here.
		critical = cert.CriticalOptions
	} else {
		if s.cfg.CertsOnly {
			return nil, errors.New("registered keys are turned off")
		}
		k, err := s.cfg.Store.FindSSHKey(key)
		if err != nil {
			return nil, errors.New("key not registered")
		}
		// An agent's key acts as its token: the login itself needs the
		// token to reach the connection from this address, and each
		// channel is checked again.
		if adm.who, err = s.cfg.Access.SSHKey(k, ap.Addr()); err != nil {
			return nil, errors.New("key not accepted")
		}
		adm.rec = []any{"key", k.Name, "fingerprint", k.Fingerprint}
	}
	// The login stands while the connection has something for it.
	adm.who, _, err = s.cfg.Access.Allow(adm.who, access.Action{Connection: meta.User(), Reach: true, Shell: s.cfg.Shells != nil})
	if err != nil {
		return nil, errors.New("no such connection with tunnel ports or shells for this key")
	}
	return &ssh.Permissions{CriticalOptions: critical, ExtraData: map[any]any{admittedKey{}: &adm}}, nil
}

// checkCert accepts a user certificate that the endpoint's authority
// signed, that names the connection as a principal, that is within its
// validity and that is on record and not revoked.
func (s *Server) checkCert(meta ssh.ConnMetadata, cert *ssh.Certificate) (store.SSHCert, error) {
	ca, err := s.cfg.Store.GetSSHCA()
	if err != nil {
		return store.SSHCert{}, err
	}
	caKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ca.PublicKey))
	if err != nil {
		return store.SSHCert{}, err
	}
	rec, err := s.cfg.Store.GetSSHCert(cert.Serial)
	if err != nil {
		return store.SSHCert{}, err
	}
	// An empty principal list would be valid for any user, so the record
	// decides as well as the certificate.
	if !rec.Live(s.now()) || rec.Fingerprint != ssh.FingerprintSHA256(cert.Key) ||
		!slices.Contains(rec.Connections, meta.User()) || !slices.Contains(cert.ValidPrincipals, meta.User()) {
		return store.SSHCert{}, errors.New("certificate revoked, expired or not for this connection")
	}
	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool { return bytes.Equal(auth.Marshal(), caKey.Marshal()) },
		Clock:           s.now,
	}
	if _, err := checker.Authenticate(meta, cert); err != nil {
		return store.SSHCert{}, err
	}
	return rec, nil
}

func (s *Server) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

// Serve accepts connections until ln is closed.
func (s *Server) Serve(ln net.Listener) error {
	for {
		nc, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		s.wg.Go(func() { s.serveConn(nc) })
	}
}

// Close ends every session. Close the listener first.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *Server) allowed(addr netip.Addr) bool {
	if len(s.cfg.AllowedCIDRs) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range s.cfg.AllowedCIDRs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *Server) serveConn(nc net.Conn) {
	ap, err := netip.ParseAddrPort(nc.RemoteAddr().String())
	if err != nil || !s.allowed(ap.Addr()) {
		_ = nc.Close()
		return
	}
	addr := ap.Addr().Unmap().String()
	if !s.switches().SSHEndpoint {
		// Turned off by the owner: the port stays bound so that turning it
		// back on needs no restart, but nobody gets as far as a login.
		_ = nc.Close()
		return
	}
	if !s.cfg.Limit.Allow(addr) {
		s.cfg.Log.Warn("ssh endpoint: too many failed logins", "addr", addr)
		_ = nc.Close()
		return
	}
	if !s.startShake(addr) {
		s.cfg.Log.Warn("ssh endpoint: too many logins in progress", "addr", addr)
		_ = nc.Close()
		return
	}
	shaking := true
	endShake := func() {
		if shaking {
			shaking = false
			s.endShake(addr)
		}
	}
	defer endShake()
	_ = nc.SetDeadline(time.Now().Add(handshakeTimeout))
	// Count a failed login once per connection if any key was refused,
	// however the client then leaves (a clean close or a reset). Clients
	// that only read the host key (ssh-keyscan) never offer a key.
	cfg := *s.ssh
	refused := false
	cfg.AuthLogCallback = func(_ ssh.ConnMetadata, method string, err error) {
		if err != nil && method != "none" {
			refused = true
		}
	}
	sc, chans, reqs, err := ssh.NewServerConn(nc, &cfg)
	if err != nil {
		var ae *ssh.ServerAuthError
		if refused || errors.As(err, &ae) {
			s.cfg.Limit.Fail(addr)
			s.cfg.Audit.Record(audit.Event{Type: audit.SSHLogin, Actor: audit.Actor{Via: audit.ViaSSH, Addr: addr},
				Err: errors.New("no registered key or valid certificate for that connection")})
		}
		_ = nc.Close()
		return
	}
	_ = nc.SetDeadline(time.Time{})
	endShake()
	s.cfg.Limit.Reset(addr)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = sc.Close()
		return
	}
	s.conns[sc] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, sc)
		s.mu.Unlock()
		_ = sc.Close()
	}()

	adm, ok := sc.Permissions.ExtraData[admittedKey{}].(*admitted)
	if !ok {
		return
	}
	who, connName := adm.who, sc.User()
	who.Login = "ssh_" + randomHex(4)
	// The login is listed for the owner from here until it ends, whether
	// or not anything is forwarded through it. The registry ends it, with
	// what is open on it, when the key is removed, the certificate runs
	// out or is revoked, the token behind an agent's key goes or loses
	// the connection, or the owner turns this way of logging in off.
	lg, ok := s.cfg.Live.Start(live.Login, who, connName)
	if !ok {
		return
	}
	since := s.now()
	info := wire.LoginInfo{ID: who.Login, Kind: who.Kind, Name: who.Name, Addr: addr, Connection: connName,
		Client: clientName(sc.ClientVersion()), Since: since}
	lg.Open(info.ID, func() any { return info })
	if tok, ok := who.Token(); ok {
		s.cfg.Store.NoteTokenUse(tok.Name, addr, audit.ViaSSH)
	}
	s.cfg.Audit.Record(audit.Event{Type: audit.SSHLogin, Actor: who.Actor, Target: connName, Attrs: append(adm.rec, "client", info.Client)})
	// Every login gets its logout, however it ends.
	defer func() {
		reason := lg.Reason()
		lg.Close()
		s.mu.Lock()
		closed := s.closed
		s.mu.Unlock()
		switch {
		case reason != "":
		case closed:
			reason = live.ReasonShutdown
		default:
			reason = live.ReasonClosed
		}
		out := []any{"reason", reason, "duration_ms", s.now().Sub(since).Milliseconds()}
		if err := who.Check(); reason == live.ReasonRevoked && err != nil {
			out = append(out, "detail", err.Error())
		}
		s.cfg.Audit.Record(audit.Event{Type: audit.SSHLogout, Actor: who.Actor, Target: connName, Attrs: out})
	}()

	ctx, cancel := context.WithCancel(lg.Context())
	defer cancel()
	// Ending the login closes its connection, and with it every channel.
	go func() {
		<-lg.Context().Done()
		_ = sc.Close()
	}()
	// Global requests (tcpip-forward for -R, keepalives) are all refused;
	// clients treat a refused keepalive as alive.
	go func() {
		for r := range reqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	var chWG sync.WaitGroup
	for nch := range chans {
		chWG.Go(func() { s.channel(ctx, connName, nch, who) })
	}
	cancel()
	chWG.Wait()
}

// clientName is the software part of a client's SSH version string, cut
// to what is safe and useful to show.
func clientName(v []byte) string {
	name := strings.TrimPrefix(string(v), "SSH-2.0-")
	name, _, _ = strings.Cut(name, " ")
	var b strings.Builder
	for _, r := range name {
		if b.Len() >= 48 {
			break
		}
		if r > 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// startShake reserves a login slot for addr, or reports that there are
// too many in progress.
func (s *Server) startShake(addr string) bool {
	k := passwd.Key(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.shakes >= maxHandshakes || s.shaking[k] >= maxHandshakesPerAddr {
		return false
	}
	s.shakes++
	s.shaking[k]++
	return true
}

func (s *Server) endShake(addr string) {
	k := passwd.Key(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shakes--
	if s.shaking[k]--; s.shaking[k] <= 0 {
		delete(s.shaking, k)
	}
}

// directTCPIP is the payload of a direct-tcpip channel open (RFC 4254 7.2).
type directTCPIP struct {
	Host     string
	Port     uint32
	OrigHost string
	OrigPort uint32
}

// originEntry works out a forward's entry from the origin port its client
// sent, as SSH clients say nothing else of it. A local port forward
// (ssh -L, a database client's SSH tab) sends the port its local
// connection came from. A forward with no listener sends a made-up one:
// OpenSSH's ssh -W sends 65535, Go's ssh.Client.Dial 0. It is shown, and
// never used for access.
func originEntry(port uint32) string {
	if port == 0 || port == 65535 {
		return wire.EntryStdio
	}
	return wire.EntryPort
}

func loopbackName(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

// channel serves one channel of a login: a forward to one of the
// connection's services (named as the destination host) or loopback
// tunnel ports, or a session where shells are served. What an agent's key
// may open is what its token lists.
func (s *Server) channel(ctx context.Context, connName string, nch ssh.NewChannel, who access.Principal) {
	if err := who.Check(); err != nil {
		s.cfg.Tunnels.Refused(who, connName, tunnel.Request{}, err)
		_ = nch.Reject(ssh.Prohibited, "this key or certificate is no longer accepted")
		return
	}
	if nch.ChannelType() == "session" && s.cfg.Shells != nil {
		who, conn, err := s.cfg.Access.Allow(who, access.Action{Connection: connName, Shell: true})
		if err != nil {
			s.cfg.Shells.Refused(who, connName, recording.KindShell, err)
			msg := connName + " does not allow shells; this endpoint only forwards its ports"
			if errors.Is(err, access.ErrScope) {
				msg = "this key may not open a shell on " + connName
			}
			_ = nch.Reject(ssh.Prohibited, msg)
			return
		}
		s.session(ctx, conn, nch, who)
		return
	}
	if nch.ChannelType() != "direct-tcpip" {
		s.cfg.Tunnels.Refused(who, connName, tunnel.Request{}, errors.New(nch.ChannelType()+" channel refused"))
		_ = nch.Reject(ssh.Prohibited, "this endpoint only forwards ports and, where allowed, runs shells")
		return
	}
	var d directTCPIP
	if err := ssh.Unmarshal(nch.ExtraData(), &d); err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, "malformed forwarding request")
		return
	}
	// The destination host names where to go: the server's own loopback
	// with a port, or one of the connection's services by name (any port).
	req := tunnel.Request{Port: int(d.Port), Entry: originEntry(d.OrigPort)}
	if !loopbackName(d.Host) {
		req.Port, req.Service = 0, d.Host
	}
	who, conn, err := s.cfg.Access.Allow(who, req.Action(connName))
	if err != nil {
		msg := fmt.Sprintf("only %s's services (as the destination host) and localhost tunnel ports may be forwarded", connName)
		switch {
		case !errors.Is(err, access.ErrScope):
			// Nowhere this connection goes: record what was asked for.
			req, err = tunnel.Request{Port: int(d.Port)}, fmt.Errorf("destination %s:%d refused: %w", d.Host, d.Port, err)
		case req.Service != "":
			msg = fmt.Sprintf("this key may not use %s on %s", req.Service, connName)
		default:
			msg = fmt.Sprintf("this key may not forward port %d on %s", req.Port, connName)
		}
		s.cfg.Tunnels.Refused(who, connName, req, err)
		_ = nch.Reject(ssh.Prohibited, msg)
		return
	}
	tun, err := s.cfg.Tunnels.Open(ctx, who, conn, req)
	if err != nil {
		msg := tunnel.Detail(err)
		if who.Kind == access.KindAgent {
			// An agent's key learns nothing about the server or the service.
			msg = transport.Neutral
		}
		_ = nch.Reject(ssh.ConnectionFailed, msg)
		return
	}
	ch, chReqs, err := nch.Accept()
	if err != nil {
		tun.Close()
		return
	}
	go ssh.DiscardRequests(chReqs)
	tun.Serve(ch)
}

// HostKey loads airlockd's endpoint host key from path, making an ed25519
// key (mode 0600) on first use, the way sshd keeps its own. It lives
// outside the vault so the endpoint works while the vault is sealed.
func HostKey(path string) (ssh.Signer, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- path under state_dir
	if errors.Is(err, os.ErrNotExist) {
		k, gerr := sshkey.Generate("airlockd")
		if gerr != nil {
			return nil, gerr
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- path under state_dir
		if err != nil {
			return nil, err
		}
		if _, err := f.Write(k.Private); err != nil {
			_ = f.Close()
			return nil, err
		}
		if err := f.Close(); err != nil {
			return nil, err
		}
		data = k.Private
	} else if err != nil {
		return nil, err
	}
	if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is readable by others (mode %v); chmod 600 it", path, fi.Mode().Perm())
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return signer, nil
}
