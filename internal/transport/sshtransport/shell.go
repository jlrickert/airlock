package sshtransport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/capbuf"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// shellGrace is how long past a tool's timeout airlockd waits before it
// gives up on the server's own timeout and closes the session.
var shellGrace = 15 * time.Second

// interpCacheFor is how long an interpreter check is trusted on a pooled
// client.
const interpCacheFor = time.Minute

// shellState is what a pooled client learned for runner mode none.
type shellState struct {
	ready   bool
	home    string
	interps map[string]interpCheck
}

type interpCheck struct {
	status string
	at     time.Time
}

// encodeLines is the stdin of the shell commands: one base64 line per value.
func encodeLines(values ...string) []byte {
	var b bytes.Buffer
	for _, v := range values {
		b.WriteString(base64.StdEncoding.EncodeToString([]byte(v)))
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// shellSetup learns the home folder and checks the server's tools, once per
// pooled client. A failure is not kept: the next call asks again, so
// installing what was missing takes effect at once.
func (t *Transport) shellSetup(ctx context.Context, cl *client) (string, error) {
	cl.mu.Lock()
	if cl.shell.ready {
		defer cl.mu.Unlock()
		return cl.shell.home, nil
	}
	cl.mu.Unlock()
	r, err := run(ctx, cl.c, cmdShellSetup, nil, 64<<10)
	if err != nil || r.exit != 0 {
		return "", fmt.Errorf("%w: shell setup: %w", transport.ErrRunner, errOrExit(err, r))
	}
	out, ok := afterMark(r.stdout)
	if !ok {
		return "", fmt.Errorf("%w: shell setup printed no mark", transport.ErrRunner)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	home := strings.TrimSpace(lines[0])
	var missing []string
	for _, l := range lines[1:] {
		if name, ok := strings.CutPrefix(l, "missing "); ok {
			if name == "coreutils-timeout" {
				name = "GNU coreutils timeout (BusyBox's does not stop a whole script)"
			}
			missing = append(missing, name)
		}
	}
	switch {
	case !strings.HasPrefix(home, "/"):
		return "", fmt.Errorf("%w: the server reports no home folder", transport.ErrRunner)
	case len(missing) > 0:
		return "", fmt.Errorf("%w: runner mode none needs %s on the server", transport.ErrRunner, strings.Join(missing, ", "))
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	cl.shell.ready, cl.shell.home = true, home
	return home, nil
}

// checkInterpreters reports the status of each path, using what this client
// checked within the last minute.
func (t *Transport) checkInterpreters(ctx context.Context, cl *client, paths []string) (map[string]string, error) {
	out := map[string]string{}
	var ask []string
	now := time.Now()
	cl.mu.Lock()
	for _, p := range paths {
		if c, ok := cl.shell.interps[p]; ok && now.Sub(c.at) < interpCacheFor {
			out[p] = c.status
		} else if !slices.Contains(ask, p) {
			ask = append(ask, p)
		}
	}
	cl.mu.Unlock()
	if len(ask) == 0 {
		return out, nil
	}
	r, err := run(ctx, cl.c, cmdShellCheck, encodeLines(ask...), 64<<10)
	if err != nil || r.exit != 0 {
		return nil, fmt.Errorf("%w: interpreter check: %w", transport.ErrRunner, errOrExit(err, r))
	}
	answer, ok := afterMark(r.stdout)
	if !ok {
		return nil, fmt.Errorf("%w: interpreter check printed no mark", transport.ErrRunner)
	}
	got := strings.Fields(string(answer))
	if len(got) != len(ask) {
		return nil, fmt.Errorf("%w: interpreter check answered %d of %d", transport.ErrRunner, len(got), len(ask))
	}
	cl.mu.Lock()
	defer cl.mu.Unlock()
	if cl.shell.interps == nil {
		cl.shell.interps = map[string]interpCheck{}
	}
	for i, p := range ask {
		out[p] = got[i]
		cl.shell.interps[p] = interpCheck{status: got[i], at: now}
	}
	return out, nil
}

// interpProblem words a check status the way the runner does.
func interpProblem(path, status string) string {
	switch status {
	case "missing":
		return path + ": not installed"
	case "not-regular":
		return path + ": not a regular file"
	case "not-executable":
		return path + ": not executable"
	case "not-root":
		return path + ": not owned by root"
	case "writable":
		return path + ": writable by group or others"
	}
	return path + ": " + status
}

// runShell runs a script request in runner mode none. Like the runner, it
// answers refusals as a response with an error code, and transport
// failures as an error.
func (t *Transport) runShell(ctx context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
	start := time.Now()
	fail := func(code, msg string) (protocol.Response, error) {
		r := protocol.Fail(req.RequestID, code, msg)
		r.DurationMS = time.Since(start).Milliseconds()
		return r, nil
	}
	switch req.Op {
	case protocol.OpRun:
	case protocol.OpBuiltin:
		return fail(protocol.CodeUnknownTool, "built-in tools need the runner, and this connection has none")
	default:
		return fail(protocol.CodeBadRequest, fmt.Sprintf("op %q is not available without the runner", req.Op))
	}
	cl, err := t.acquire(ctx, conn)
	if err != nil {
		return protocol.Response{}, err
	}
	defer t.release(cl)
	home, err := t.shellSetup(ctx, cl)
	if err != nil {
		return protocol.Response{}, err
	}
	plan, perr := protocol.PlanRun(&req, home, plainInterpreter)
	if perr != nil {
		return fail(perr.Code, perr.Message)
	}
	statuses, err := t.checkInterpreters(ctx, cl, plan.Argv[:1])
	if err != nil {
		return protocol.Response{}, err
	}
	if st := statuses[plan.Argv[0]]; st != "ok" {
		return fail(protocol.CodeInterpreter, interpProblem(plan.Argv[0], st))
	}

	secs := max(1, int(math.Ceil(plan.Timeout.Seconds())))
	words := slices.Concat(plan.Env, plan.Argv)
	dir := plan.Dir
	if dir == "" {
		dir = home
	}
	in := encodeLines(append([]string{strconv.Itoa(secs), dir, strconv.Itoa(len(words))}, words...)...)
	in = append(in, encodeLines(string(plan.Script))...)

	rctx, cancel := context.WithTimeout(ctx, plan.Timeout+shellGrace)
	defer cancel()
	// The mark lines come on top of the script's output.
	limit := int(plan.MaxOutput) + len(shellMark) + 1
	ran := time.Now()
	res, err := runCapped(rctx, cl.c, cmdShellRun, in, limit)
	elapsed, ranFor := time.Since(start), time.Since(ran)
	if err != nil && !errors.Is(err, errCapped) {
		if errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			res.TimedOut, res.ExitCode = true, -1
		} else {
			return protocol.Response{}, fmt.Errorf("%w: %w", transport.ErrRunner, err)
		}
	}
	stdout, ok := afterMark(res.Stdout)
	if !ok && !res.TimedOut {
		return protocol.Response{}, fmt.Errorf("%w: the run command failed before the script started (exit %d)", transport.ErrRunner, res.ExitCode)
	}
	stderr, _ := afterMark(res.Stderr)
	res.Stdout, res.Stderr = capped(stdout, int(plan.MaxOutput), &res.Truncated), capped(stderr, int(plan.MaxOutput), &res.Truncated)
	// timeout exits 124 when it stopped the script, and 137 when it had
	// to kill it; a script may exit with those itself, so the clock
	// decides, counting from when the command started, not the login.
	if (res.ExitCode == 124 || res.ExitCode == 137) && ranFor >= plan.Timeout {
		res.TimedOut = true
	}
	// env reports an interpreter it could not start with its path; the
	// agent gets the runner's fixed words instead.
	if (res.ExitCode == 126 || res.ExitCode == 127) && len(res.Stdout) == 0 && bytes.HasPrefix(res.Stderr, []byte("env: ")) {
		res.Stderr = []byte("could not start the interpreter")
	}
	resp := res.Response(req.Tool.WithDefaults())
	resp.RequestID, resp.DurationMS = req.RequestID, elapsed.Milliseconds()
	return resp, nil
}

// plainInterpreter is the plan's interpreter check in runner mode none.
// The server checks the interpreter itself (cmdShellCheck), so this only
// refuses what env would misread as a variable.
func plainInterpreter(path string) error {
	if strings.Contains(path, "=") {
		return fmt.Errorf("%s: contains =, which runner mode none cannot run", path)
	}
	return nil
}

// capped keeps at most limit bytes of b, noting when it cut.
func capped(b []byte, limit int, truncated *bool) []byte {
	if len(b) > limit {
		*truncated = true
		return b[:limit]
	}
	return b
}

// errCapped means the output passed its limit and the session was closed.
var errCapped = errors.New("output over the limit")

// runCapped runs one constant command, keeping at most limit bytes of each
// stream. Past the limit it closes the session, so the script stops at its
// next write instead of running on unread.
func runCapped(ctx context.Context, c *ssh.Client, cmd string, stdin []byte, limit int) (*protocol.Result, error) {
	sess, err := c.NewSession()
	if err != nil {
		return &protocol.Result{}, fmt.Errorf("open session: %w", err)
	}
	defer func() { _ = sess.Close() }()
	full := make(chan struct{})
	var once sync.Once
	over := func() { once.Do(func() { close(full) }) }
	out := &capbuf.Buffer{Max: limit, Full: over}
	errBuf := &capbuf.Buffer{Max: limit, Full: over}
	sess.Stdout, sess.Stderr = out, errBuf
	sess.Stdin = bytes.NewReader(stdin)
	if err := sess.Start(cmd); err != nil {
		return &protocol.Result{}, fmt.Errorf("start: %w", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()

	var waitErr error
	capped := false
	select {
	case waitErr = <-done:
	case <-full:
		capped = true
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		waitErr = <-done
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		waitErr = <-done
	}
	res := &protocol.Result{Stdout: out.Bytes(), Stderr: errBuf.Bytes(), Truncated: out.Truncated() || errBuf.Truncated()}
	var ee *ssh.ExitError
	switch {
	case capped:
		res.ExitCode = -1
		return res, errCapped
	case ctx.Err() != nil:
		return res, ctx.Err()
	case waitErr == nil:
	case errors.As(waitErr, &ee):
		res.ExitCode = ee.ExitStatus()
		if ee.Signal() != "" {
			res.ExitCode = 128 + signalNumber(ee.Signal())
		}
	default:
		return res, waitErr
	}
	return res, nil
}

// signalNumber maps the common signal names an SSH server reports.
func signalNumber(name string) int {
	switch ssh.Signal(name) {
	case ssh.SIGHUP:
		return 1
	case ssh.SIGINT:
		return 2
	case ssh.SIGKILL:
		return 9
	case ssh.SIGPIPE:
		return 13
	case ssh.SIGTERM:
		return 15
	}
	return 0
}

// testShell is Test for runner mode none: it checks the server's tools and
// the interpreters the connection's scripts would use.
func (t *Transport) testShell(ctx context.Context, conn store.Connection) (rep wire.TestReport, err error) {
	start := time.Now()
	rep = wire.TestReport{Connection: conn.Name, RunnerMode: conn.RunnerMode, RunnerStatus: wire.RunnerNone}
	defer func() { rep.DurationMS = time.Since(start).Milliseconds() }()
	cl, err := t.acquire(ctx, conn)
	if err != nil {
		return rep, err
	}
	defer t.release(cl)
	rep.Arch = cl.arch
	if _, err := t.shellSetup(ctx, cl); err != nil {
		return rep, err
	}
	paths, err := t.interpretersFor(conn)
	if err != nil {
		return rep, err
	}
	probe := &protocol.Probe{Version: "none", Arch: cl.arch, Builtins: []string{}, Interpreters: []protocol.InterpreterStatus{}}
	if len(paths) > 0 {
		st, err := t.checkInterpreters(ctx, cl, paths)
		if err != nil {
			return rep, err
		}
		for _, p := range paths {
			s := protocol.InterpreterStatus{Path: p, OK: st[p] == "ok"}
			if !s.OK {
				s.Reason = interpProblem(p, st[p])
			}
			probe.Interpreters = append(probe.Interpreters, s)
		}
	}
	rep.Probe = probe
	return rep, nil
}

// interpretersFor lists the interpreters the scripts resolve to on the
// connection, sorted. Every script may run on every connection.
func (t *Transport) interpretersFor(conn store.Connection) ([]string, error) {
	cur, err := t.cfg.Store.CurrentScripts()
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, v := range cur {
		in, err := spec.ResolveInterpreter(v.Definition, conn.Interpreters)
		if err == nil && !slices.Contains(paths, in[0]) {
			paths = append(paths, in[0])
		}
	}
	slices.Sort(paths)
	return paths, nil
}
