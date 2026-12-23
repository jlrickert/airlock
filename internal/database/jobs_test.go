package database

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// begin starts a job that reads shop, whose work is run.
func (f *fixture) begin(t *testing.T, who access.Principal, writes string, run func(context.Context, func(engine.Event)) (outcome, error)) (wire.DatabaseJob, error) {
	t.Helper()
	held, _, err := f.use(who, "db/shop", store.DBRead)
	must(t, err)
	got, err := f.start(t.Context(), who, held, spec{kind: wire.JobTransfer, from: "db/shop", to: writes, conn: "web-1", writes: writes},
		func(context.Context) (*work, error) {
			return &work{plan: wire.JobPlan{Steps: []string{"a", "b"}}, run: run, close: func() {}}, nil
		})
	if err != nil {
		return wire.DatabaseJob{}, err
	}
	return *got.Job, nil
}

func untilDone(ctx context.Context, _ func(engine.Event)) (outcome, error) {
	<-ctx.Done()
	return outcome{}, ctx.Err()
}

func TestJobRuns(t *testing.T) {
	f := newFixture(t)
	step := make(chan struct{})
	j, err := f.begin(t, f.owner, "", func(_ context.Context, on func(engine.Event)) (outcome, error) {
		on(engine.Event{Kind: engine.EventProgress, Phase: "data", Covers: engine.Coverage{Table: "orders"}, Chunk: 2, Bytes: 10})
		on(engine.Event{Kind: engine.EventProgress, Phase: "data", Covers: engine.Coverage{Table: "orders"}, Chunk: 2, Bytes: 30})
		on(engine.Event{Kind: engine.EventFinished, Step: 1, Bytes: 5, Finished: 1})
		<-step
		<-step
		return outcome{recovery: "bak_1", notices: []string{"mind"}}, nil
	})
	must(t, err)
	step <- struct{}{}
	got, err := f.Job(t.Context(), f.owner, j.ID, 0)
	must(t, err)
	if !got.Running() || got.Bytes != 35 || got.Finished != 1 || got.Total != 2 || !slices.Equal(got.Now, []string{"data orders (part 2)"}) {
		t.Errorf("while running: %+v", got)
	}
	close(step)
	got, err = f.Job(t.Context(), f.owner, j.ID, time.Minute)
	must(t, err)
	if got.State != wire.JobDone || got.Finished != 2 || got.Recovery != "bak_1" || got.Now != nil || got.Ended.IsZero() {
		t.Errorf("done: %+v", got)
	}
	recs, _ := f.ring.Read(0, audit.Filter{}, 0)
	if last := recs[len(recs)-1]; last.Type != EventJobEnd || last.Attrs["recovery"] != "bak_1" {
		t.Errorf("audited %+v", last)
	}
}

// A job stands on its token: it ends when the token goes, and only that
// token and the owner see it.
func TestJobIsItsTokens(t *testing.T) {
	f := newFixture(t)
	grant := store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead}}
	mine, other := f.agent(t, "mine", grant), f.agent(t, "other", grant)
	j, err := f.begin(t, mine, "", untilDone)
	must(t, err)
	if _, err := f.Job(t.Context(), other, j.ID, 0); !errors.Is(err, ErrNoJob) {
		t.Errorf("another token sees the job: %v", err)
	}
	if _, err := f.Stop(t.Context(), other, j.ID); !errors.Is(err, ErrNoJob) {
		t.Errorf("another token stops the job: %v", err)
	}
	if n := len(f.Jobs(other)); n != 0 {
		t.Errorf("another token lists %d jobs", n)
	}
	if len(f.Jobs(mine)) != 1 || len(f.Jobs(f.owner)) != 1 {
		t.Error("the job is not listed")
	}
	must(t, f.st.RevokeToken("mine"))
	got, err := f.Job(t.Context(), f.owner, j.ID, time.Minute)
	must(t, err)
	if got.State != wire.JobStopped || !strings.Contains(got.Error, "revoked") {
		t.Errorf("after the token was revoked: %+v", got)
	}
	if again := f.agent(t, "mine", grant); len(f.Jobs(again)) != 0 {
		t.Error("a new token of the same name sees the old one's jobs")
	}
}

// Changing what a policy denies ends what was allowed before.
func TestJobEndsWhenRulesChange(t *testing.T) {
	f := newFixture(t)
	who := f.agent(t, "mine", store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead}})
	j, err := f.begin(t, who, "", untilDone)
	must(t, err)
	_, err = f.st.UpdateDatabasePolicy("personal", func(p *store.DatabasePolicy) error {
		p.DenyTables = append(p.DenyTables, "cards")
		return nil
	})
	must(t, err)
	got, err := f.Job(t.Context(), who, j.ID, time.Minute)
	must(t, err)
	if got.State != wire.JobStopped {
		t.Errorf("job %+v", got)
	}
}

func TestJobLimits(t *testing.T) {
	f := newFixture(t)
	a, err := f.begin(t, f.owner, "copy", untilDone)
	must(t, err)
	if _, err := f.begin(t, f.owner, "copy", untilDone); !errors.Is(err, ErrBusy) {
		t.Errorf("two jobs write to one database: %v", err)
	}
	_, err = f.begin(t, f.owner, "", untilDone)
	must(t, err)
	if _, err := f.begin(t, f.owner, "", untilDone); !errors.Is(err, ErrBusy) {
		t.Errorf("a third job: %v", err)
	}
	got, err := f.Stop(t.Context(), f.owner, a.ID)
	must(t, err)
	if got.State != wire.JobStopped || !strings.Contains(got.Error, "owner") {
		t.Errorf("stopped: %+v", got)
	}
	_, err = f.begin(t, f.owner, "copy", untilDone)
	must(t, err)
	if n := len(f.live.Active(live.Job)); n != 1 {
		t.Errorf("active on %d connections", n)
	}
}

// What a job reads is not dropped while it does.
func TestDropWaits(t *testing.T) {
	f := newFixture(t)
	reads := &job{reads: "db/shop", info: wire.DatabaseJob{Kind: wire.JobBackup, State: wire.JobRunning}}
	must(t, f.add(reads))
	for writes, want := range map[string]error{"db/shop": ErrBusy, "db/copy": nil} {
		j := &job{writes: writes, info: wire.DatabaseJob{Kind: wire.JobDrop, State: wire.JobRunning}}
		if err := f.add(j); !errors.Is(err, want) {
			t.Errorf("dropping %s: %v", writes, err)
		}
		f.forget(j)
	}
}

// What the server and the programs said is for the owner.
func TestJobFailure(t *testing.T) {
	f := newFixture(t)
	who := f.agent(t, "mine", store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead}})
	said := errors.New(`FATAL: role "app" on 10.0.0.5`)
	j, err := f.begin(t, who, "", func(context.Context, func(engine.Event)) (outcome, error) {
		return outcome{}, &siphon.Failure{Total: 2, Steps: []*siphon.StepError{{Phase: "data", Covers: engine.Coverage{Table: "orders"}, Err: said}}}
	})
	must(t, err)
	agent, err := f.Job(t.Context(), who, j.ID, time.Minute)
	must(t, err)
	if agent.State != wire.JobFailed || agent.Error != "1 of 2 steps failed; the owner can see why" ||
		len(agent.Failed) != 1 || agent.Failed[0] != (wire.JobFailure{Step: "data orders"}) {
		t.Errorf("the agent sees %+v", agent)
	}
	owner, err := f.Job(t.Context(), f.owner, j.ID, 0)
	must(t, err)
	if owner.Failed[0].Error != said.Error() {
		t.Errorf("the owner sees %+v", owner)
	}
	if got := Neutral(errors.Join(errors.New("x"), said)); strings.Contains(got, "10.0.0.5") {
		t.Errorf("neutral says %q", got)
	}
}

// What agents may not ask for is refused before anything connects.
func TestAgentRequests(t *testing.T) {
	f := newFixture(t)
	who := f.agent(t, "mine",
		store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead, store.DBBackup}},
		store.DatabaseGrant{Servers: store.Scope{All: true}, Databases: []string{"copy"}, Actions: []string{store.DBWrite}})
	base := wire.DatabaseTransfer{From: "db/shop", To: "db/copy"}
	for name, tc := range map[string]struct {
		edit func(*wire.DatabaseTransfer)
		want error
	}{
		"sql":         {func(in *wire.DatabaseTransfer) { in.Where = map[string]string{"orders": "1=1"} }, ErrRequest},
		"snapshot":    {func(in *wire.DatabaseTransfer) { in.Snapshot = true }, ErrRequest},
		"no recovery": {func(in *wire.DatabaseTransfer) { in.NoRecovery = true }, ErrRequest},
		"content":     {func(in *wire.DatabaseTransfer) { in.Content = "sql" }, ErrRequest},
		"backwards":   {func(in *wire.DatabaseTransfer) { in.From, in.To = "db/copy", "db/shop" }, access.ErrScope},
		"making it":   {func(in *wire.DatabaseTransfer) { in.CreateDatabase = true }, access.ErrScope},
		"onto itself": {func(in *wire.DatabaseTransfer) { in.From = "db/copy" }, ErrRequest},
	} {
		in := base
		tc.edit(&in)
		if _, err := f.Transfer(t.Context(), who, in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := len(f.tr.Calls()); n != 0 || len(f.Jobs(f.owner)) != 0 {
		t.Error("something ran")
	}
}
