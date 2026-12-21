package sshtransport

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/crypto/ssh"
)

// testServer is a small SSH server that runs exec requests with /bin/sh in
// a temporary home folder and records every command.
type testServer struct {
	addr     string
	home     string
	hostKey  ssh.PublicKey
	ln       net.Listener
	mu       sync.Mutex
	commands []string
	forwards []string
	logins   int
	// ca, if set, is a user certificate authority the server trusts;
	// certs are the certificates that logged in.
	ca    ssh.PublicKey
	certs []*ssh.Certificate
	// banner, if set, is printed on stdout and stderr before each command,
	// as a login shell's startup files might.
	banner string
	// requests records session requests other than exec (pty-req TERM
	// WxH, window-change WxH, env K=V, shell, subsystem NAME).
	requests []string
	// noStreamLocal refuses socket forwarding, as sshd with
	// AllowStreamLocalForwarding no.
	noStreamLocal bool
}

func (s *testServer) note(r string) {
	s.mu.Lock()
	s.requests = append(s.requests, r)
	s.mu.Unlock()
}

// Requests returns the recorded session requests.
func (s *testServer) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func newTestServer(t *testing.T, userKey ssh.PublicKey, password string) *testServer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	s := &testServer{home: t.TempDir(), hostKey: signer.PublicKey()}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if userKey != nil && bytes.Equal(k.Marshal(), userKey.Marshal()) {
				return nil, nil
			}
			// With a trusted authority, as sshd with TrustedUserCAKeys.
			if cert, ok := k.(*ssh.Certificate); ok {
				s.mu.Lock()
				ca := s.ca
				s.mu.Unlock()
				if ca == nil {
					return nil, errors.New("denied")
				}
				checker := &ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return bytes.Equal(a.Marshal(), ca.Marshal()) }}
				// The permissions carry source-address, which the server
				// library enforces from what is returned here.
				perms, err := checker.Authenticate(meta, cert)
				if err != nil {
					return nil, err
				}
				s.mu.Lock()
				s.certs = append(s.certs, cert)
				s.mu.Unlock()
				return perms, nil
			}
			return nil, errors.New("denied")
		},
		PasswordCallback: func(_ ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
			if password != "" && string(p) == password {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(signer)
	s.ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.addr = s.ln.Addr().String()
	t.Cleanup(func() { s.ln.Close() })
	go func() {
		for {
			nc, err := s.ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	return s
}

func (s *testServer) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		nc.Close()
		return
	}
	s.mu.Lock()
	s.logins++
	s.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() == "direct-streamlocal@openssh.com" {
			s.mu.Lock()
			no := s.noStreamLocal
			s.mu.Unlock()
			if no {
				_ = nch.Reject(ssh.Prohibited, "streamlocal forwarding disabled")
				continue
			}
		}
		if nch.ChannelType() == "direct-tcpip" || nch.ChannelType() == "direct-streamlocal@openssh.com" {
			go s.forward(nch)
			continue
		}
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs)
	}
}

func (s *testServer) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	var cmd *exec.Cmd
	done := make(chan struct{})
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p struct {
				Term          string
				Cols, Rows    uint32
				Width, Height uint32
				Modes         string
			}
			ok := ssh.Unmarshal(req.Payload, &p) == nil
			s.note(fmt.Sprintf("pty-req %s %dx%d", p.Term, p.Cols, p.Rows))
			_ = req.Reply(ok, nil)
		case "window-change":
			var p struct{ Cols, Rows, Width, Height uint32 }
			_ = ssh.Unmarshal(req.Payload, &p)
			s.note(fmt.Sprintf("window-change %dx%d", p.Cols, p.Rows))
		case "env":
			var p struct{ Name, Value string }
			_ = ssh.Unmarshal(req.Payload, &p)
			s.note("env " + p.Name + "=" + p.Value)
			_ = req.Reply(true, nil)
		case "exec", "shell", "subsystem":
			if cmd != nil || (req.Type != "shell" && len(req.Payload) < 4) {
				_ = req.Reply(false, nil)
				continue
			}
			line := "exec /bin/sh"
			switch req.Type {
			case "exec":
				line = string(req.Payload[4:])
			case "subsystem":
				// The test server's one subsystem, "echo", copies its
				// input back and exits 3; any other is refused.
				name := string(req.Payload[4:])
				s.note("subsystem " + name)
				if name != "echo" {
					_ = req.Reply(false, nil)
					continue
				}
				line = "cat; exit 3"
			default:
				s.note("shell")
			}
			s.mu.Lock()
			s.commands = append(s.commands, line)
			s.mu.Unlock()
			s.mu.Lock()
			banner := s.banner
			s.mu.Unlock()
			if banner != "" {
				_, _ = io.WriteString(ch, banner)
				_, _ = io.WriteString(ch.Stderr(), banner)
			}
			cmd = exec.Command("/bin/sh", "-c", line)
			cmd.Dir = s.home
			cmd.Env = []string{"HOME=" + s.home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "SERVER_ONLY=1"}
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			stdin, _ := cmd.StdinPipe()
			if err := cmd.Start(); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			go func() {
				_, _ = io.Copy(stdin, ch)
				stdin.Close()
			}()
			go func() {
				_ = cmd.Wait()
				status := make([]byte, 4)
				code := cmd.ProcessState.ExitCode()
				if code < 0 {
					code = 255
				}
				binary.BigEndian.PutUint32(status, uint32(code))
				_, _ = ch.SendRequest("exit-status", false, status)
				ch.Close()
				close(done)
			}()
		case "signal":
			if cmd != nil && cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
	if cmd != nil {
		<-done
	}
}

// forward serves a direct-tcpip channel like sshd: it dials the requested
// address and copies both ways, passing half-closes through.
func (s *testServer) forward(nch ssh.NewChannel) {
	var req struct {
		Host     string
		Port     uint32
		OrigHost string
		OrigPort uint32
	}
	network, addr := "tcp", ""
	if nch.ChannelType() == "direct-tcpip" {
		if err := ssh.Unmarshal(nch.ExtraData(), &req); err != nil {
			_ = nch.Reject(ssh.ConnectionFailed, "bad request")
			return
		}
		addr = net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port)))
	} else {
		// A unix socket, as OpenSSH forwards them.
		var sl struct {
			SocketPath string
			Reserved0  string
			Reserved1  uint32
		}
		if err := ssh.Unmarshal(nch.ExtraData(), &sl); err != nil {
			_ = nch.Reject(ssh.ConnectionFailed, "bad request")
			return
		}
		network, addr = "unix", sl.SocketPath
	}
	s.mu.Lock()
	s.forwards = append(s.forwards, addr)
	s.mu.Unlock()
	nc, err := net.Dial(network, addr)
	if err != nil {
		_ = nch.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nch.Accept()
	if err != nil {
		nc.Close()
		return
	}
	go ssh.DiscardRequests(reqs)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(nc, ch)
		_ = nc.(interface{ CloseWrite() error }).CloseWrite()
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(ch, nc)
		_ = ch.CloseWrite()
	}()
	wg.Wait()
	ch.Close()
	nc.Close()
}

func (s *testServer) Forwards() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.forwards...)
}

func (s *testServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.commands...)
}

func (s *testServer) Logins() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logins
}

func (s *testServer) ResetCommands() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = nil
}
