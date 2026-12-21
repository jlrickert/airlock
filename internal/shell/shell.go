// Package shell runs shells and commands on a connection's server for the
// owner and for agent tokens allowed to, records each one (package
// recording) and audits it. It runs sftp sessions too. The HTTPS endpoint
// (Handler) uses Service, and so do the SSH endpoint (package sshd) and the
// run_command MCP tool.
package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/wire"
)

// Defaults are the limits a zero field of Config.Limits takes. The
// per-connection limit counts every session, however it was opened.
var Defaults = live.Limits{PerConnection: 4, IdleTimeout: 30 * time.Minute, MaxDuration: 12 * time.Hour}

// Why a session ended, in the shell_close audit record.
const (
	ReasonExited    = wire.ShellExited // the remote side ended
	ReasonClient    = "client"         // the client went away
	ReasonIdle      = live.ReasonIdle
	ReasonMax       = live.ReasonMax
	ReasonShutdown  = live.ReasonShutdown
	ReasonRevoked   = live.ReasonRevoked
	ReasonRecording = "recording" // the transcript could not be written, or is full
	ReasonTimeout   = "timeout"   // run_command's own timeout
)

// Errors from Start.
var (
	ErrNotAllowed = errors.New("this connection does not allow shells")
	ErrBusy       = errors.New("too many shells on this connection")
	ErrRecording  = errors.New("the session cannot be recorded, so it was not started")
)

// Detail explains a failure to the owner. Agents are told
// transport.Neutral.
func Detail(err error) string {
	switch {
	case errors.Is(err, ErrBusy), errors.Is(err, ErrNotAllowed), errors.Is(err, ErrRecording):
		return err.Error()
	default:
		return transport.Detail(err)
	}
}

// idleEvery is how often an open session checks whether it has gone
// idle.
const idleEvery = 5 * time.Second

// Config configures a Service.
type Config struct {
	Store      *store.Store
	Transport  transport.SessionOpener
	Recordings *recording.Store
	// Access checks the credentials presented at the HTTPS endpoint.
	Access *access.Authority
	// Live lists the open sessions and ends them.
	Live *live.Registry
	// Audit receives shell_open and shell_close records.
	Audit  *audit.Log
	Log    *slog.Logger
	Limits live.Limits
}

// Service opens sessions.
type Service struct {
	cfg Config
}

// New returns a Service.
func New(cfg Config) *Service {
	cfg.Limits = cfg.Limits.Or(Defaults)
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	cfg.Live.Limit(live.Shell, cfg.Limits.PerConnection)
	return &Service{cfg: cfg}
}

// Limits returns the effective limits.
func (s *Service) Limits() live.Limits { return s.cfg.Limits }

// maxAuditCommand bounds the command text in audit records; the
// recording keeps all of it.
const maxAuditCommand = 4096

// audit records a session opening (or being refused, with err) or
// closing. mode is the kind of session; run_command's are named for the
// tool that opened them.
func (s *Service) audit(typ string, who access.Principal, conn, mode string, err error, extra ...any) {
	attrs := []any{"mode", mode}
	if who.Grant != "" {
		attrs = append(attrs, "grant", who.Grant)
	}
	e := audit.Event{Type: typ, Actor: who.Actor, Target: conn, Err: err, Attrs: append(attrs, extra...)}
	if mode == recording.KindRunCommand {
		e.Tool = builtin.RunCommand
	}
	s.cfg.Audit.Record(e)
}

// Refused records a session refused before opening.
func (s *Service) Refused(who access.Principal, conn, kind string, why error) {
	s.audit(audit.ShellOpen, who, conn, kind, why)
}

// KindOf names what a request runs.
func KindOf(req transport.SessionRequest) string {
	switch {
	case req.Subsystem != "":
		return recording.KindSubsystem
	case req.Command != "":
		return recording.KindExec
	default:
		return recording.KindShell
	}
}

// Start opens a recorded session. The caller has had who allowed a shell
// on the connection; Start checks the connection still allows shells.
// Run or Close the result.
func (s *Service) Start(ctx context.Context, who access.Principal, conn store.Connection, req transport.SessionRequest, kind string) (*Session, error) {
	if !conn.AllowShell {
		s.Refused(who, conn.Name, kind, ErrNotAllowed)
		return nil, ErrNotAllowed
	}
	sess, ok := s.cfg.Live.Start(live.Shell, who, conn.Name)
	if !ok {
		s.Refused(who, conn.Name, kind, ErrBusy)
		return nil, ErrBusy
	}
	width, height, term := 0, 0, ""
	if req.PTY != nil {
		width, height, term = req.PTY.Width, req.PTY.Height, req.PTY.Term
	}
	meta := recording.Meta{Who: who.Kind + ":" + who.Name, Addr: who.Addr, Connection: conn.Name, Kind: kind, Command: req.Command}
	if kind == recording.KindSubsystem {
		meta.Command = req.Subsystem
	}
	rec, err := s.cfg.Recordings.Create(meta, width, height, term)
	if err != nil {
		sess.Close()
		s.cfg.Log.Error("shell: recording", "err", err)
		s.Refused(who, conn.Name, kind, err)
		return nil, ErrRecording
	}
	ts, err := s.cfg.Transport.OpenSession(ctx, conn, req)
	if err != nil {
		_ = rec.Marker("not opened: " + transport.Neutral)
		_ = rec.Close()
		sess.Close()
		s.audit(audit.ShellOpen, who, conn.Name, kind, err, "recording", rec.Meta.ID)
		return nil, err
	}
	ss := &Session{s: s, who: who, conn: conn.Name, kind: kind, rec: rec, ts: ts, opened: time.Now(), live: sess}
	ss.last.Store(ss.opened.UnixNano())
	sess.Open(rec.Meta.ID, func() any { return ss.info() })
	extra := []any{"recording", rec.Meta.ID}
	if meta.Command != "" {
		extra = append(extra, "command", clip(meta.Command, maxAuditCommand))
	}
	s.audit(audit.ShellOpen, who, conn.Name, kind, nil, extra...)
	return ss, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// Session is an open, recorded session.
type Session struct {
	s      *Service
	who    access.Principal
	conn   string
	kind   string
	rec    *recording.Recorder
	ts     transport.Session
	opened time.Time
	live   *live.Session
	last   atomic.Int64
	up     atomic.Int64
	down   atomic.Int64
	once   sync.Once
}

// ID is the session's recording ID.
func (ss *Session) ID() string { return ss.rec.Meta.ID }

func (ss *Session) info() wire.ShellInfo {
	return wire.ShellInfo{ID: ss.ID(), Mode: ss.kind, Kind: ss.who.Kind, Name: ss.who.Name, Addr: ss.who.Addr,
		Via: ss.who.Via, Connection: ss.conn, Parent: ss.who.Parent(), Opened: ss.opened, LastActive: time.Unix(0, ss.last.Load())}
}

func (ss *Session) touch() { ss.last.Store(time.Now().UnixNano()) }

func (ss *Session) recordFailed(err error) {
	ss.s.cfg.Log.Error("shell: recording", "recording", ss.ID(), "err", err)
	ss.live.End(ReasonRecording)
}

// Resize forwards a terminal size change and records it.
func (ss *Session) Resize(w, h int) {
	if w <= 0 || h <= 0 || w > 10000 || h > 10000 {
		return
	}
	if err := ss.rec.Resize(w, h); err != nil {
		ss.recordFailed(err)
		return
	}
	_ = ss.ts.Resize(w, h)
}

// Signal forwards a signal by its SSH name and records it.
func (ss *Session) Signal(name string) {
	if err := ss.rec.Marker("signal " + name); err != nil {
		ss.recordFailed(err)
		return
	}
	_ = ss.ts.Signal(name)
}

// End stops the session with a reason (one of the Reason constants).
func (ss *Session) End(reason string) { ss.live.End(reason) }

// Result is how a session ended.
type Result struct {
	Exit      transport.Exit
	Reason    string
	Up, Down  int64
	Duration  time.Duration
	Recording string
}

// recWriter records output (unless recording only metadata) and counts it.
type recWriter struct {
	ss     *Session
	w      io.Writer
	record bool
}

func (r recWriter) Write(p []byte) (int, error) {
	r.ss.touch()
	r.ss.down.Add(int64(len(p)))
	if r.record {
		if err := r.ss.rec.Output(p); err != nil {
			r.ss.recordFailed(err)
			return 0, err
		}
	}
	if _, err := r.w.Write(p); err != nil {
		r.ss.live.End(ReasonClient)
		return 0, err
	}
	return len(p), nil
}

// Run pipes the session until it ends: in to the server (recorded as
// input; nil sends nothing), the server's stdout and stderr to out and
// errOut (recorded as output). Sftp sessions record byte counts only.
func (ss *Session) Run(in io.Reader, out, errOut io.Writer) Result {
	record := ss.kind != recording.KindSubsystem
	lim := ss.s.cfg.Limits
	deadline := ss.opened.Add(lim.MaxDuration)
	if !ss.who.Until.IsZero() && ss.who.Until.Before(deadline) {
		deadline = ss.who.Until
	}
	go ss.watch(deadline, lim.IdleTimeout)

	if in == nil {
		_ = ss.ts.Stdin().Close()
	} else {
		go func() {
			buf := make([]byte, 32<<10)
			for {
				n, err := in.Read(buf)
				if n > 0 {
					ss.touch()
					ss.up.Add(int64(n))
					if record {
						if rerr := ss.rec.Input(buf[:n]); rerr != nil {
							ss.recordFailed(rerr)
							return
						}
					}
					if _, werr := ss.ts.Stdin().Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					_ = ss.ts.Stdin().Close()
					return
				}
			}
		}()
	}
	var wg sync.WaitGroup
	wg.Go(func() { _, _ = io.Copy(recWriter{ss, out, record}, ss.ts.Stdout()) })
	wg.Go(func() { _, _ = io.Copy(recWriter{ss, errOut, record}, ss.ts.Stderr()) })
	wg.Wait()
	exit, _ := ss.ts.Wait()
	reason := ReasonExited
	if why := ss.live.Reason(); why != "" {
		reason = why
	}
	return ss.finish(exit, reason)
}

// watch ends the session at its deadline or when idle, and closes the
// ended session, whose output then closes. The registry ends it when its
// credential stops allowing it.
func (ss *Session) watch(deadline time.Time, idle time.Duration) {
	tick := time.NewTicker(min(idleEvery, idle))
	defer tick.Stop()
	until := time.NewTimer(time.Until(deadline))
	defer until.Stop()
	for {
		select {
		case <-ss.live.Context().Done():
			_ = ss.ts.Close()
			return
		case <-until.C:
			ss.live.End(ReasonMax)
		case <-tick.C:
			if time.Since(time.Unix(0, ss.last.Load())) >= idle {
				ss.live.End(ReasonIdle)
			}
		}
	}
}

func (ss *Session) finish(exit transport.Exit, reason string) Result {
	res := Result{Exit: exit, Reason: reason, Up: ss.up.Load(), Down: ss.down.Load(),
		Duration: time.Since(ss.opened), Recording: ss.ID()}
	ss.once.Do(func() {
		_ = ss.ts.Close()
		end := fmt.Sprintf("exit %d", exit.Code)
		if exit.Signal != "" {
			end = "signal " + exit.Signal
		}
		_ = ss.rec.Marker(end + "; " + reason)
		if err := ss.rec.Close(); err != nil {
			ss.s.cfg.Log.Error("shell: recording", "recording", ss.ID(), "err", err)
		}
		ss.live.Close()
		extra := []any{"recording", ss.ID(), "reason", reason, "exit_code", exit.Code, "bytes_up", res.Up,
			"bytes_down", res.Down, "duration_ms", res.Duration.Milliseconds(), "recording_bytes", ss.rec.Size()}
		if exit.Signal != "" {
			extra = append(extra, "signal", exit.Signal)
		}
		ss.s.audit(audit.ShellClose, ss.who, ss.conn, ss.kind, nil, extra...)
	})
	return res
}

// Close ends a session that was never Run.
func (ss *Session) Close() {
	ss.live.End(ReasonClient)
	ss.finish(transport.Exit{Code: -1}, ReasonClient)
}
