package database

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/wire"
)

const (
	// DefaultJobs is how many jobs run at once, and DefaultJobTime how long
	// one may, when nothing else is configured.
	DefaultJobs    = 4
	DefaultJobTime = 12 * time.Hour
	// prepareTime bounds planning a job. Planning a restore reads the whole
	// backup.
	prepareTime = 10 * time.Minute
	// Jobs that are over stay listed for jobsFor, the last jobsKept of them.
	jobsFor  = 7 * 24 * time.Hour
	jobsKept = 200
	// MaxWait is how long Job waits for one to end.
	MaxWait = time.Minute
)

// ReasonCancelled ends a job whoever started it no longer wants.
const ReasonCancelled = "cancelled"

// spec is a job before it is planned.
type spec struct {
	kind     string
	event    string // its audit record's type
	from, to string
	// conn is the connection it is listed under, and writes the lockKey of
	// the database it writes to, one job at a time.
	conn, writes string
	// reads is the lockKey of the database it reads, which is not dropped
	// meanwhile.
	reads string
	dry   bool
	attrs []any
}

// work is a planned job.
type work struct {
	plan wire.JobPlan
	run  func(ctx context.Context, onEvent func(engine.Event)) (outcome, error)
	// close lets go of what planning opened, whether or not it ran.
	close func()
}

// outcome is what a job did besides moving bytes.
type outcome struct {
	bytes            int64
	backup, recovery string
	notices          []string
}

// job is one that runs, or has.
type job struct {
	who    access.Principal
	writes string
	reads  string
	sess   *live.Session
	done   chan struct{}

	mu    sync.Mutex
	info  wire.DatabaseJob
	err   error
	steps map[int]engine.Event // what each step last said
	now   map[int]string       // the steps that are running
}

// jobs are the jobs since airlockd started.
type jobs struct {
	mu   sync.Mutex
	list []*job
}

// owns reports whether who may see and stop the job: the owner, or the
// agent token that started it. A token made again under its name is
// another.
func (j *job) owns(who access.Principal) bool {
	if isOwner(who) {
		return true
	}
	mine, ok := j.who.Token()
	theirs, ok2 := who.Token()
	return ok && ok2 && mine.Generation() == theirs.Generation()
}

func (j *job) view(who access.Principal) wire.DatabaseJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := j.info
	for _, i := range slices.Sorted(maps.Keys(j.now)) {
		out.Now = append(out.Now, j.now[i])
	}
	out.Notices, out.Failed = slices.Clone(out.Notices), slices.Clone(out.Failed)
	if !isOwner(who) {
		out.By, out.ByKind = "", ""
		out.Error = Neutral(j.err)
		for i := range out.Failed {
			out.Failed[i].Error = ""
		}
	}
	return out
}

func (j *job) running() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.info.Running()
}

// event follows the job's own steps.
func (j *job) event(e engine.Event) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.info.Bytes += e.Bytes - j.steps[e.Step].Bytes
	j.steps[e.Step] = e
	j.info.Finished = max(j.info.Finished, e.Finished)
	switch e.Kind {
	case engine.EventFinished:
		delete(j.now, e.Step)
	default:
		j.now[e.Step] = stepName(e.Phase, e.Covers, e.Chunk)
	}
}

// add lists a new job, unless too many run or one already writes to the
// same database.
func (s *Service) add(j *job) error {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	running := 0
	for _, o := range s.jobs.list {
		if !o.running() {
			continue
		}
		running++
		if j.writes != "" && o.writes == j.writes {
			return fmt.Errorf("%w: another job is writing to %s", ErrBusy, j.info.To)
		}
		if j.drops(o) || o.drops(j) {
			return fmt.Errorf("%w: a job reads what another drops", ErrBusy)
		}
	}
	if running >= s.cfg.MaxJobs {
		return fmt.Errorf("%w: %d jobs are running already", ErrBusy, running)
	}
	s.jobs.list = append(s.jobs.list, j)
	return nil
}

// drops reports whether the job drops what the other reads.
func (j *job) drops(o *job) bool { return j.info.Kind == wire.JobDrop && j.writes == o.reads }

// forget unlists a job that never ran.
func (s *Service) forget(j *job) {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	s.jobs.list = slices.DeleteFunc(s.jobs.list, func(o *job) bool { return o == j })
}

// prune forgets jobs that ended long ago.
func (s *Service) prune() {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	over := 0
	for i := len(s.jobs.list) - 1; i >= 0; i-- {
		j := s.jobs.list[i]
		if j.running() {
			continue
		}
		if over++; over > jobsKept || time.Since(j.info.Ended) > jobsFor {
			s.jobs.list = slices.Delete(s.jobs.list, i, i+1)
		}
	}
}

// start plans a job for who and, unless it is a dry run, sets it going.
// The job stands on held, whose check fails when a token, its rules or a
// database changes, and ends when that does.
func (s *Service) start(ctx context.Context, who, held access.Principal, sp spec, plan func(context.Context) (*work, error)) (wire.JobStart, error) {
	s.prune()
	if sp.dry {
		ctx, cancel := context.WithTimeout(ctx, prepareTime)
		defer cancel()
		w, err := plan(ctx)
		if err != nil {
			return wire.JobStart{}, err
		}
		w.close()
		if err := held.Check(); err != nil {
			return wire.JobStart{}, err
		}
		return wire.JobStart{DryRun: true, Plan: &w.plan}, nil
	}

	id := randomID("job_", 6)
	j := &job{who: who, writes: sp.writes, reads: sp.reads, done: make(chan struct{}), steps: map[int]engine.Event{}, now: map[int]string{},
		info: wire.DatabaseJob{ID: id, Kind: sp.kind, From: sp.from, To: sp.to, State: wire.JobRunning,
			By: who.Name, ByKind: who.Kind, Started: time.Now().UTC()}}
	if err := s.add(j); err != nil {
		return wire.JobStart{}, err
	}
	sess, ok := s.cfg.Live.Start(live.Job, held, sp.conn)
	if !ok {
		s.forget(j)
		return wire.JobStart{}, stopped(live.ReasonShutdown)
	}
	j.sess = sess
	// Planning ends with the request, or when it takes too long. What it
	// opened then lives as long as the job.
	unhook := context.AfterFunc(ctx, func() { sess.End(ReasonCancelled) })
	slow := time.AfterFunc(prepareTime, func() { sess.End(live.ReasonMax) })
	w, err := plan(sess.Context())
	slow.Stop()
	if !unhook() && err == nil {
		err = ctx.Err()
	}
	if reason := sess.Reason(); reason != "" {
		if err == nil {
			w.close()
		}
		err = stopped(reason)
	} else if err == nil && !held.Valid() {
		w.close()
		err = held.Check()
	}
	if err != nil {
		s.forget(j)
		sess.Close()
		return wire.JobStart{}, err
	}
	j.mu.Lock()
	j.info.Total, j.info.Notices = len(w.plan.Steps), w.plan.Notices
	j.mu.Unlock()
	sess.Open(id, func() any { return j.view(access.Principal{}) })
	go s.run(j, w, sp)
	info := j.view(who)
	return wire.JobStart{Plan: &w.plan, Job: &info}, nil
}

// run carries a job out and records how it ended.
func (s *Service) run(j *job, w *work, sp spec) {
	limit := time.AfterFunc(s.cfg.JobTime, func() { j.sess.End(live.ReasonMax) })
	out, err := w.run(j.sess.Context(), j.event)
	limit.Stop()
	w.close()
	state := wire.JobDone
	if err != nil {
		state = wire.JobFailed
		if reason := j.sess.Reason(); reason != "" {
			state, err = wire.JobStopped, stopped(reason)
		}
	}
	j.mu.Lock()
	j.err = err
	j.info.State, j.info.Ended = state, time.Now().UTC()
	j.info.Backup, j.info.Recovery = out.backup, out.recovery
	if out.notices != nil {
		j.info.Notices = out.notices
	}
	if state == wire.JobDone {
		j.info.Finished = j.info.Total
		j.info.Bytes = max(j.info.Bytes, out.bytes)
	}
	if err != nil {
		j.info.Error = err.Error()
	}
	var failed *siphon.Failure
	if state == wire.JobFailed && errors.As(err, &failed) {
		for _, f := range failed.Steps {
			j.info.Failed = append(j.info.Failed, wire.JobFailure{Step: stepName(f.Phase, f.Covers, f.Chunk), Error: f.Err.Error()})
		}
	}
	clear(j.now)
	info := j.info
	j.mu.Unlock()

	attrs := []any{"job", info.ID, "kind", info.Kind, "state", info.State, "bytes", info.Bytes,
		"steps", info.Finished, "of", info.Total, "duration_ms", info.Ended.Sub(info.Started).Milliseconds()}
	if info.Backup != "" {
		attrs = append(attrs, "backup", info.Backup)
	}
	if info.Recovery != "" {
		attrs = append(attrs, "recovery", info.Recovery)
	}
	s.cfg.Audit.Record(audit.Event{Type: EventJobEnd, Actor: j.who.Actor, Target: sp.conn, Subject: subject(sp), Err: err, Attrs: attrs})
	if err != nil {
		s.cfg.Log.Warn("database job did not finish", "job", info.ID, "err", err)
	}
	// Whoever waited sees it over, and its slot free.
	j.sess.Close()
	close(j.done)
}

// subject names what a job is about in the audit log.
func subject(sp spec) string {
	if sp.from == "" {
		return sp.to
	}
	if sp.to == "" {
		return sp.from
	}
	return sp.from + " to " + sp.to
}

// request records what was asked, and what came of it.
func (s *Service) request(who access.Principal, sp spec, got wire.JobStart, err error) {
	attrs := append([]any{"dry_run", sp.dry}, sp.attrs...)
	if got.Job != nil {
		attrs = append(attrs, "job", got.Job.ID)
	}
	s.cfg.Audit.Record(audit.Event{Type: sp.event, Actor: who.Actor, Target: sp.conn, Subject: subject(sp), Err: err, Attrs: attrs})
}

// Jobs lists the jobs who may see, newest first.
func (s *Service) Jobs(who access.Principal) []wire.DatabaseJob {
	s.jobs.mu.Lock()
	list := slices.Clone(s.jobs.list)
	s.jobs.mu.Unlock()
	out := []wire.DatabaseJob{}
	for _, j := range slices.Backward(list) {
		if j.owns(who) {
			out = append(out, j.view(who))
		}
	}
	return out
}

func (s *Service) job(who access.Principal, id string) (*job, error) {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	for _, j := range s.jobs.list {
		if j.info.ID == id && j.owns(who) {
			return j, nil
		}
	}
	return nil, ErrNoJob
}

// Job returns one job, after waiting up to wait for it to end.
func (s *Service) Job(ctx context.Context, who access.Principal, id string, wait time.Duration) (wire.DatabaseJob, error) {
	j, err := s.job(who, id)
	if err != nil {
		return wire.DatabaseJob{}, err
	}
	if wait > 0 {
		t := time.NewTimer(min(wait, MaxWait))
		defer t.Stop()
		select {
		case <-j.done:
		case <-t.C:
		case <-ctx.Done():
		}
	}
	return j.view(who), nil
}

// Stop ends a running job and returns once it has let go, or ctx is done.
func (s *Service) Stop(ctx context.Context, who access.Principal, id string) (wire.DatabaseJob, error) {
	j, err := s.job(who, id)
	if err != nil {
		return wire.DatabaseJob{}, err
	}
	if !j.running() {
		return j.view(who), nil
	}
	reason := ReasonCancelled
	if isOwner(who) {
		reason = live.ReasonEnded
	}
	j.sess.End(reason)
	s.cfg.Audit.Record(audit.Event{Type: EventJobStop, Actor: who.Actor, Subject: id})
	select {
	case <-j.done:
	case <-ctx.Done():
	}
	return j.view(who), nil
}

func isOwner(who access.Principal) bool { return who.Kind == access.KindOwner }
