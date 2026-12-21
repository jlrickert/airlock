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
	cl, err := t.acquireKey(ctx, conn, conn.Name+shellPool)
	if err != nil {
		return nil, err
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
		term := p.Term
		if term == "" {
			term = "xterm"
		}
		if err := s.sess.RequestPty(term, p.Height, p.Width, modes); err != nil {
			return fmt.Errorf("terminal refused: %w", err)
		}
	}
	switch {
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
