package sshtransport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/capbuf"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// streamStderrMax is how much of a stream script's stderr is kept for
// the audit log.
const streamStderrMax = 64 << 10

// streamStart is how long a stream script has to start once its request
// is sent.
var streamStart = 30 * time.Second

// OpenStream implements transport.Dialer. The script runs on the
// tunnel client, so a long transfer never holds up tool runs. It returns
// once the script is about to start; a refusal by the runner comes back
// as an error.
func (t *Transport) OpenStream(ctx context.Context, conn store.Connection, req protocol.Request) (transport.Stream, error) {
	req, red, err := t.withSecrets(conn, req)
	if err != nil {
		return nil, err
	}
	s, err := t.openStream(ctx, conn, req)
	if err != nil {
		return nil, red.err(err)
	}
	s.red = red
	return s, nil
}

func (t *Transport) openStream(ctx context.Context, conn store.Connection, req protocol.Request) (*stream, error) {
	cl, err := t.acquireKey(ctx, conn, conn.Name+tunnelPool)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			t.release(cl)
		}
	}()
	var cmd string
	var header []byte
	var cleanup func()
	if conn.RunnerMode == store.RunnerNone {
		if cmd, header, err = t.shellStream(ctx, cl, req); err != nil {
			return nil, err
		}
	} else {
		if cmd, cleanup, _, _, err = t.place(ctx, conn, cl); err != nil {
			return nil, err
		}
		cmd += argStream
		if header, err = protocol.EncodeStreamRequest(req); err != nil {
			return nil, fmt.Errorf("%w: %w", transport.ErrRunner, err)
		}
	}
	s, err := startStream(ctx, cl.c, cmd, header)
	if err != nil {
		if cleanup != nil {
			cleanup()
		}
		return nil, err
	}
	s.done = func() { t.release(cl) }
	ok = true
	return s, nil
}

// shellStream prepares a stream for runner mode none: the command and
// its header lines.
func (t *Transport) shellStream(ctx context.Context, cl *client, req protocol.Request) (string, []byte, error) {
	home, err := t.shellSetup(ctx, cl)
	if err != nil {
		return "", nil, err
	}
	plan, perr := protocol.PlanStream(&req, home, plainInterpreter)
	if perr != nil {
		return "", nil, fmt.Errorf("%w: %s", transport.ErrRunner, perr.Message)
	}
	statuses, err := t.checkInterpreters(ctx, cl, plan.Argv[:1])
	if err != nil {
		return "", nil, err
	}
	if st := statuses[plan.Argv[0]]; st != "ok" {
		return "", nil, fmt.Errorf("%w: %s", transport.ErrRunner, interpProblem(plan.Argv[0], st))
	}
	secs := max(1, int(math.Ceil(plan.Timeout.Seconds())))
	words := slices.Concat(plan.Env, plan.Argv)
	dir := plan.Dir
	if dir == "" {
		dir = home
	}
	in := encodeLines(append([]string{strconv.Itoa(secs), dir, strconv.Itoa(len(words))}, words...)...)
	return cmdShellStream, append(in, encodeLines(string(plan.Script))...), nil
}

// stream is a running stream script on an SSH session.
type stream struct {
	sess   *ssh.Session
	stdin  io.WriteCloser
	stdout io.Reader
	errBuf *capbuf.Buffer
	exited chan struct{} // closed once the session has ended
	code   int
	once   sync.Once
	done   func()
	red    redactor // hides secret values in the stderr tail
}

// startStream runs cmd, sends header, and waits for the mark on stdout:
// the script is then about to start, and what follows is its output.
func startStream(ctx context.Context, c *ssh.Client, cmd string, header []byte) (*stream, error) {
	sess, err := c.NewSession()
	if err != nil {
		return nil, fmt.Errorf("%w: open session: %w", transport.ErrUnreachable, err)
	}
	s := &stream{sess: sess, errBuf: &capbuf.Buffer{Max: streamStderrMax}, exited: make(chan struct{}), done: func() {}}
	fail := func(err error) (*stream, error) {
		_ = sess.Close()
		return nil, err
	}
	if s.stdin, err = sess.StdinPipe(); err != nil {
		return fail(err)
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		return fail(err)
	}
	sess.Stderr = &markWriter{w: s.errBuf}
	if err := sess.Start(cmd); err != nil {
		return fail(fmt.Errorf("%w: start: %w", transport.ErrRunner, err))
	}
	go func() {
		err := sess.Wait()
		var ee *ssh.ExitError
		switch {
		case err == nil:
		case errors.As(err, &ee):
			s.code = ee.ExitStatus()
		default:
			s.code = -1
		}
		close(s.exited)
	}()
	if _, err := s.stdin.Write(header); err != nil {
		return fail(fmt.Errorf("%w: send request: %w", transport.ErrRunner, err))
	}

	past := &markReader{r: out}
	found := make(chan error, 1)
	go func() { found <- past.skip() }()
	timer := time.NewTimer(streamStart)
	defer timer.Stop()
	select {
	case err := <-found:
		if err != nil {
			// The command ended before the script started.
			code, stderr := s.Exit()
			return fail(fmt.Errorf("%w: %s", transport.ErrRunner, refusal(code, stderr)))
		}
		s.stdout = past
		return s, nil
	case <-timer.C:
		return fail(fmt.Errorf("%w: the stream did not start in %s", transport.ErrRunner, streamStart))
	case <-ctx.Done():
		return fail(ctx.Err())
	}
}

// refusal words why a stream never started: the runner's reason when it
// gave one.
func refusal(code int, stderr string) string {
	for line := range strings.SplitSeq(stderr, "\n") {
		var e protocol.Error
		if json.Unmarshal([]byte(line), &e) == nil && e.Code != "" {
			return fmt.Sprintf("stream refused: %s: %s", e.Code, e.Message)
		}
	}
	return fmt.Sprintf("the stream ended before the script started (exit %d): %s", code, strings.TrimSpace(stderr))
}

// streamFailed ends a stream whose script failed, so the client sees a
// broken stream rather than a clean end of data.
type streamFailed struct{ code int }

func (e streamFailed) Error() string {
	return fmt.Sprintf("the stream script failed (exit %d)", e.code)
}

// BrokenStream implements transport.BrokenStream.
func (streamFailed) BrokenStream() bool { return true }

// Read returns the script's output. At its end, a script that failed
// gives an error instead of io.EOF.
func (s *stream) Read(p []byte) (int, error) {
	n, err := s.stdout.Read(p)
	if errors.Is(err, io.EOF) && n == 0 {
		if code, _ := s.Exit(); code != 0 {
			return 0, streamFailed{code: code}
		}
	}
	return n, err
}

func (s *stream) Write(p []byte) (int, error) { return s.stdin.Write(p) }

// CloseWrite ends the script's stdin.
func (s *stream) CloseWrite() error { return s.stdin.Close() }

// Exit waits briefly for the script's exit status.
func (s *stream) Exit() (int, string) {
	select {
	case <-s.exited:
		return s.code, s.red.apply(string(s.errBuf.Bytes()))
	case <-time.After(killGrace):
		return -1, s.red.apply(string(s.errBuf.Bytes()))
	}
}

// Close stops the script if it still runs and frees the pooled client.
func (s *stream) Close() error {
	select {
	case <-s.exited:
	default:
		_ = s.sess.Signal(ssh.SIGTERM)
	}
	err := s.sess.Close()
	s.once.Do(func() { s.done() })
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return err
}
