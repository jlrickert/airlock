package sshtransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// shellPool is appended to a connection's name for the pool key of its
// shells and commands, so a long interactive session never holds up tool
// runs or tunnels.
const shellPool = "\x00shell"

// OpenSession implements transport.SessionOpener.
func (t *Transport) OpenSession(ctx context.Context, conn store.Connection, req transport.SessionRequest) (transport.Session, error) {
	if req.DropStartup && (req.Command == "" || req.PTY != nil) {
		return nil, errors.New("DropStartup needs a command and no terminal")
	}
	cl, err := t.acquireKey(ctx, conn, conn.Name+shellPool)
	if err != nil {
		return nil, err
	}
	if req.Subsystem != "" {
		return openSubsystem(cl.c, req.Subsystem, func() { t.release(cl) })
	}
	s := &session{done: func() { t.release(cl) }}
	if s.sess, err = cl.c.NewSession(); err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
	}
	if err := s.start(req); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

type session struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	stderr io.Reader
	once   sync.Once
	done   func()
}

func (s *session) start(req transport.SessionRequest) error {
	var err error
	if s.stdin, err = s.sess.StdinPipe(); err != nil {
		return err
	}
	out, err := s.sess.StdoutPipe()
	if err != nil {
		return err
	}
	errOut, err := s.sess.StderrPipe()
	if err != nil {
		return err
	}
	s.stdout, s.stderr = out, errOut
	for k, v := range req.Env {
		_ = s.sess.Setenv(k, v) // refused unless the server's AcceptEnv lists it
	}
	if p := req.PTY; p != nil {
		modes := ssh.TerminalModes{}
		for k, v := range p.Modes {
			modes[k] = v
		}
		term := p.Term
		if term == "" {
			term = "xterm"
		}
		if err := s.sess.RequestPty(term, p.Height, p.Width, modes); err != nil {
			return fmt.Errorf("terminal refused: %w", err)
		}
	}
	switch {
	case req.Command != "" && req.DropStartup:
		s.stdout, s.stderr = &markReader{r: out}, &markReader{r: errOut}
		err = s.sess.Start("echo " + shellMark + "; echo " + shellMark + " >&2; " + req.Command)
	case req.Command != "":
		err = s.sess.Start(req.Command)
	default:
		err = s.sess.Shell()
	}
	if err != nil {
		return fmt.Errorf("the server refused the session: %w", err)
	}
	return nil
}

func (s *session) Stdin() io.WriteCloser { return s.stdin }
func (s *session) Stdout() io.Reader     { return s.stdout }
func (s *session) Stderr() io.Reader     { return s.stderr }

func (s *session) Resize(w, h int) error { return s.sess.WindowChange(h, w) }

func (s *session) Signal(name string) error { return s.sess.Signal(ssh.Signal(name)) }

func (s *session) Wait() (transport.Exit, error) {
	err := s.sess.Wait()
	var ee *ssh.ExitError
	switch {
	case err == nil:
		return transport.Exit{}, nil
	case errors.As(err, &ee):
		return transport.Exit{Code: ee.ExitStatus(), Signal: ee.Signal()}, nil
	case errors.As(err, new(*ssh.ExitMissingError)):
		return transport.Exit{Code: -1}, nil
	default:
		return transport.Exit{Code: -1}, err
	}
}

func (s *session) Close() error {
	var err error
	if s.sess != nil {
		err = s.sess.Close()
	}
	s.once.Do(s.done)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return err
}

// subsystem is a subsystem (sftp) on a bare session channel. ssh.Session
// is not used for it: its Wait only works after Start or Shell, so a
// subsystem's exit status would be lost.
type subsystem struct {
	ch   ssh.Channel
	exit chan transport.Exit
	once sync.Once
	done func()
}

func openSubsystem(c *ssh.Client, name string, done func()) (transport.Session, error) {
	ch, reqs, err := c.OpenChannel("session", nil)
	if err != nil {
		done()
		return nil, fmt.Errorf("%w: %w", transport.ErrUnreachable, err)
	}
	s := &subsystem{ch: ch, exit: make(chan transport.Exit, 1), done: done}
	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{name}))
	if err == nil && !ok {
		err = errors.New("ssh: subsystem request failed")
	}
	if err != nil {
		go ssh.DiscardRequests(reqs)
		_ = s.Close()
		return nil, fmt.Errorf("the server refused the session: %w", err)
	}
	go func() { s.exit <- exitFrom(reqs) }()
	return s, nil
}

// exitFrom reads a session channel's requests until it closes and returns
// how the remote program ended (RFC 4254 6.10); Code is -1 when the server
// never said.
func exitFrom(reqs <-chan *ssh.Request) transport.Exit {
	exit := transport.Exit{Code: -1}
	for r := range reqs {
		switch r.Type {
		case "exit-status":
			var p struct{ Status uint32 }
			if ssh.Unmarshal(r.Payload, &p) == nil {
				exit = transport.Exit{Code: int(p.Status)}
			}
		case "exit-signal":
			var p struct {
				Signal     string
				CoreDumped bool
				Message    string
				Lang       string
			}
			if ssh.Unmarshal(r.Payload, &p) == nil {
				exit = transport.Exit{Code: -1, Signal: p.Signal}
			}
		}
		if r.WantReply {
			_ = r.Reply(false, nil)
		}
	}
	return exit
}

// chanStdin closes only the sending side, so the subsystem sees end of
// input and can still answer.
type chanStdin struct{ ch ssh.Channel }

func (c chanStdin) Write(p []byte) (int, error) { return c.ch.Write(p) }
func (c chanStdin) Close() error                { return c.ch.CloseWrite() }

func (s *subsystem) Stdin() io.WriteCloser { return chanStdin{s.ch} }
func (s *subsystem) Stdout() io.Reader     { return s.ch }
func (s *subsystem) Stderr() io.Reader     { return s.ch.Stderr() }

func (s *subsystem) Resize(int, int) error { return nil }

func (s *subsystem) Signal(name string) error {
	_, err := s.ch.SendRequest("signal", false, ssh.Marshal(struct{ Signal string }{name}))
	return err
}

func (s *subsystem) Wait() (transport.Exit, error) {
	e := <-s.exit
	s.exit <- e // Wait may be called again
	return e, nil
}

func (s *subsystem) Close() error {
	err := s.ch.Close()
	s.once.Do(s.done)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return err
}
