package sshtransport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/capbuf"
)

type result struct {
	stdout   []byte
	stderr   []byte
	exit     int
	overflow bool
}

// errNoExit means the command ended without an exit status (killed or the
// session dropped).
var errNoExit = errors.New("remote command ended without an exit status")

// killGrace is how long a cancelled command gets between SIGTERM and the
// session being closed.
var killGrace = 5 * time.Second

// run executes one constant command in a new session. Its stdout is what
// the command printed, without anything the login shell printed first.
func run(ctx context.Context, c *ssh.Client, cmd string, stdin []byte, maxOut int) (result, error) {
	sess, err := c.NewSession()
	if err != nil {
		return result{}, fmt.Errorf("open session: %w", err)
	}
	defer func() { _ = sess.Close() }()
	out := &capbuf.Buffer{Max: maxOut}
	errBuf := &capbuf.Buffer{Max: 64 << 10}
	sess.Stdout, sess.Stderr = &markWriter{w: out}, errBuf
	if stdin != nil {
		sess.Stdin = bytes.NewReader(stdin)
	}
	if err := sess.Start(marked(cmd)); err != nil {
		return result{}, fmt.Errorf("start: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		select {
		case waitErr = <-done:
		case <-time.After(killGrace):
			_ = sess.Signal(ssh.SIGKILL)
			_ = sess.Close()
			waitErr = <-done
		}
		if waitErr == nil {
			waitErr = ctx.Err()
		}
	}

	r := result{stdout: out.Bytes(), stderr: errBuf.Bytes(), overflow: out.Truncated()}
	var ee *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case waitErr == nil:
	case errors.As(waitErr, &ee):
		r.exit = ee.ExitStatus()
	case errors.As(waitErr, &missing):
		return r, errNoExit
	default:
		return r, waitErr
	}
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	return r, nil
}
