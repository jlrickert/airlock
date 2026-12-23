package cli

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/wire"
)

// selectionFlags are the flags that choose what a job takes.
type selectionFlags struct {
	sel     wire.DatabaseSelection
	kinds   map[string]*string
	rows    wire.DatabaseRows
	since   string
	until   string
	columns []string
	where   []string
}

func (s *selectionFlags) objects(f *pflag.FlagSet) {
	f.StringArrayVar(&s.sel.Tables, "table", nil, "only this table: "+patternHelp+" (repeatable)")
	f.StringArrayVar(&s.sel.Exclude, "exclude", nil, "not this table or view (repeatable)")
	s.kinds = map[string]*string{}
	for _, k := range []string{"views", "routines", "events", "triggers"} {
		s.kinds[k] = f.String(k, "", "yes or no (default: as the tables chosen need)")
	}
}

func (s *selectionFlags) narrow(f *pflag.FlagSet) {
	f.IntVar(&s.rows.Limit, "limit", 0, "at most this many rows of each table, the newest")
	f.StringVar(&s.since, "since", "", "only rows from this time on: a duration back (30d) or a time (2026-01-02 or RFC 3339)")
	f.StringVar(&s.until, "until", "", "only rows before this time")
	f.StringVar(&s.rows.TimeColumn, "time-column", "", "column --since, --until and --limit go by")
	f.StringArrayVar(&s.columns, "table-time-column", nil, "TABLE=COLUMN for one table (repeatable)")
	f.StringArrayVar(&s.where, "where", nil, "TABLE=SQL condition for one table (repeatable)")
}

func parseWhen(flag, s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if d, err := spec.ParseDuration(s); err == nil && d > 0 {
		return time.Now().Add(-d).UTC().Truncate(time.Second), nil
	}
	for _, layout := range []string{time.RFC3339, time.DateOnly} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, nil
		}
	}
	return time.Time{}, usagef("--%s %q must be a duration like 30d, or a time like 2026-01-02 or 2026-01-02T15:04:05Z", flag, s)
}

func (s *selectionFlags) parse() error {
	for name, to := range map[string]**bool{"views": &s.sel.Views, "routines": &s.sel.Routines, "events": &s.sel.Events, "triggers": &s.sel.Triggers} {
		switch v := *s.kinds[name]; v {
		case "":
		case "yes", "no":
			yes := v == "yes"
			*to = &yes
		default:
			return usagef("--%s must be yes or no", name)
		}
	}
	var err error
	if s.rows.Since, err = parseWhen("since", s.since); err != nil {
		return err
	}
	if s.rows.Until, err = parseWhen("until", s.until); err != nil {
		return err
	}
	if s.rows.TimeColumns, err = kv(s.columns, "--table-time-column"); err != nil {
		return err
	}
	s.rows.Where, err = kv(s.where, "--where")
	return err
}

// jobFlags are how a job is started and followed.
type jobFlags struct{ dry, detach bool }

func (j *jobFlags) flags(f *pflag.FlagSet) {
	f.BoolVar(&j.dry, "dry-run", false, "show what it would do, and do nothing")
	f.BoolVar(&j.detach, "detach", false, "return once it runs; follow it with airlock job wait")
}

// startJob asks for a job, or its plan, and follows it to its end.
func (a *App) startJob(ctx context.Context, kind string, in any, j jobFlags) error {
	path := client.Path("jobs", kind)
	if j.dry {
		path += "/plan"
	}
	var out wire.JobStart
	if err := a.call(ctx, "POST", path, in, &out); err != nil {
		return err
	}
	if j.dry {
		return a.show(out.Plan, func() { a.showPlan(*out.Plan) })
	}
	if j.detach {
		return a.show(out.Job, func() {
			fmt.Fprintf(a.Err, "%s runs; follow it with: airlock job wait %s\n", out.Job.ID, out.Job.ID)
		})
	}
	return a.followJob(ctx, *out.Job)
}

// followJob shows a job's progress until it ends. The job goes on when
// this is interrupted.
func (a *App) followJob(ctx context.Context, j wire.DatabaseJob) error {
	id := j.ID
	live := !a.jsonOut && a.interactive()
	for j.Running() {
		if live {
			fmt.Fprintf(a.Err, "\r\x1b[K%s", truncate(jobLine(j), 100))
		}
		wait := "30s"
		if live {
			wait = "1s"
		}
		if err := a.call(ctx, "GET", client.Path("jobs", id)+"?wait="+wait, nil, &j); err != nil {
			if live {
				fmt.Fprintln(a.Err)
			}
			if ctx.Err() != nil {
				fmt.Fprintf(a.Err, "%s still runs; stop it with: airlock job stop %s\n", id, id)
			}
			return err
		}
	}
	if live {
		fmt.Fprint(a.Err, "\r\x1b[K")
	}
	if err := a.show(j, func() { a.showJob(j) }); err != nil {
		return err
	}
	if j.State != wire.JobDone {
		return &ExitErr{Code: ExitError, Err: fmt.Errorf("%s %s", j.ID, j.State)}
	}
	return nil
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func jobLine(j wire.DatabaseJob) string {
	line := fmt.Sprintf("%s: %d of %d steps, %s", j.ID, j.Finished, j.Total, human.Bytes(j.Bytes))
	if len(j.Now) > 0 {
		line += ": " + strings.Join(j.Now, ", ")
	}
	return line
}

func (a *App) showPlan(p wire.JobPlan) {
	what := p.Kind + " of " + orDefault(p.From, p.To)
	if p.From != "" && p.To != "" {
		what += " into " + p.To
	}
	fmt.Fprintf(a.Out, "%s, about %s in %d steps\n", what, human.Bytes(p.Bytes), len(p.Steps))
	for _, s := range p.First {
		fmt.Fprintf(a.Out, "  first: %s\n", s)
	}
	for _, s := range p.Steps {
		fmt.Fprintf(a.Out, "  %s\n", s)
	}
	for _, n := range p.Notices {
		fmt.Fprintf(a.Out, "note: %s\n", n)
	}
}

func (a *App) showJob(j wire.DatabaseJob) {
	p := func(k, v string) {
		if v != "" {
			fmt.Fprintf(a.Out, "%-10s %s\n", k+":", v)
		}
	}
	p("job", j.ID)
	p("kind", j.Kind)
	p("from", j.From)
	p("to", j.To)
	p("state", j.State)
	p("by", j.ByKind+" "+j.By)
	p("steps", fmt.Sprintf("%d of %d", j.Finished, j.Total))
	p("moved", human.Bytes(j.Bytes))
	end := j.Ended
	if j.Running() {
		end = time.Now()
	}
	p("took", human.Duration(end.Sub(j.Started)))
	p("now", strings.Join(j.Now, ", "))
	p("backup", j.Backup)
	p("recovery", j.Recovery)
	p("error", j.Error)
	for _, f := range j.Failed {
		fmt.Fprintf(a.Out, "failed: %s: %s\n", f.Step, f.Error)
	}
	for _, n := range j.Notices {
		fmt.Fprintf(a.Out, "note: %s\n", n)
	}
}

func transferCmd(a *App) *cobra.Command {
	var in wire.DatabaseTransfer
	var sel selectionFlags
	var j jobFlags
	c := &cobra.Command{
		Use:   "transfer FROM TO",
		Short: "Copy a database, or part of it, into another of the same engine",
		Long: "Copies FROM into TO through airlockd, which stores none of it. Tables of the same names in TO are replaced; " +
			"what would be lost is backed up first (see airlock backup list) unless you pass --no-recovery.",
		Args: refArg(2, "give the database to read and the one to write, each as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sel.parse(); err != nil {
				return err
			}
			in.From, in.To, in.DatabaseSelection, in.DatabaseRows = args[0], args[1], sel.sel, sel.rows
			return a.startJob(cmd.Context(), wire.JobTransfer, in, j)
		},
	}
	f := c.Flags()
	sel.objects(f)
	sel.narrow(f)
	j.flags(f)
	f.StringVar(&in.Content, "content", "", "what moves: "+strings.Join(wire.DatabaseContentKinds(), ", "))
	f.BoolVar(&in.Snapshot, "snapshot", false, "read everything in one transaction")
	f.BoolVar(&in.CreateDatabase, "create-database", false, "make the destination when its server does not have it")
	f.BoolVar(&in.NoRecovery, "no-recovery", false, "do not back up what the destination loses")
	return c
}

func backUpCmd(a *App) *cobra.Command {
	var in wire.DatabaseBackup
	var sel selectionFlags
	var j jobFlags
	c := &cobra.Command{
		Use:   "backup SERVER/DATABASE",
		Short: "Back a database up, or part of it, and keep that on airlockd",
		Args:  refArg(1, "give one database, as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := sel.parse(); err != nil {
				return err
			}
			in.Database, in.DatabaseSelection, in.DatabaseRows = args[0], sel.sel, sel.rows
			return a.startJob(cmd.Context(), wire.JobBackup, in, j)
		},
	}
	f := c.Flags()
	sel.objects(f)
	sel.narrow(f)
	j.flags(f)
	f.BoolVar(&in.Snapshot, "snapshot", false, "read everything in one transaction")
	return c
}

func idArg(prefix, what string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != 1 || !strings.HasPrefix(args[0], prefix) {
			return usagef("give one %s ID, as airlock %s list shows", what, what)
		}
		return nil
	}
}

func jobCmd(a *App) *cobra.Command {
	c := noun("job", "Transfers, backups, restores and drops that run, or ran since airlockd started")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List jobs, newest first",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var l []wire.DatabaseJob
			if err := a.call(cmd.Context(), "GET", "/jobs", nil, &l); err != nil {
				return err
			}
			return a.show(l, func() {
				var rows [][]string
				for _, j := range l {
					rows = append(rows, []string{j.ID, j.Kind, orDash(j.From), orDash(j.To), j.State,
						fmt.Sprintf("%d/%d", j.Finished, j.Total), human.Bytes(j.Bytes), j.By, j.Started.Local().Format("2006-01-02 15:04")})
				}
				a.table([]string{"ID", "KIND", "FROM", "TO", "STATE", "STEPS", "MOVED", "BY", "STARTED"}, rows)
			})
		},
	})
	get := func(ctx context.Context, method, id string) (wire.DatabaseJob, error) {
		var j wire.DatabaseJob
		err := a.call(ctx, method, client.Path("jobs", id), nil, &j)
		return j, err
	}
	c.AddCommand(&cobra.Command{
		Use:   "show ID",
		Short: "Show a job, and why it failed",
		Args:  idArg("job_", "job"),
		RunE: func(cmd *cobra.Command, args []string) error {
			j, err := get(cmd.Context(), "GET", args[0])
			if err != nil {
				return err
			}
			return a.show(j, func() { a.showJob(j) })
		},
	}, &cobra.Command{
		Use:   "wait ID",
		Short: "Follow a job until it ends",
		Args:  idArg("job_", "job"),
		RunE: func(cmd *cobra.Command, args []string) error {
			j, err := get(cmd.Context(), "GET", args[0])
			if err != nil {
				return err
			}
			return a.followJob(cmd.Context(), j)
		},
	}, &cobra.Command{
		Use:   "stop ID",
		Short: "Stop a running job",
		Args:  idArg("job_", "job"),
		RunE: func(cmd *cobra.Command, args []string) error {
			j, err := get(cmd.Context(), "DELETE", args[0])
			if err != nil {
				return err
			}
			return a.show(j, func() { fmt.Fprintf(a.Err, "%s: %s\n", j.ID, j.State) })
		},
	})
	return c
}

func backupCmd(a *App) *cobra.Command {
	c := noun("backup", "Database backups kept on airlockd")
	c.Long = "Backups are made with airlock database backup, and before a transfer, restore or drop loses something. They stay " +
		"until you delete them, are not encrypted, and are not part of airlockd backup."
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List backups, newest first",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var l wire.BackupList
			if err := a.call(cmd.Context(), "GET", "/backups", nil, &l); err != nil {
				return err
			}
			return a.show(l, func() {
				var rows [][]string
				for _, b := range l.Backups {
					rows = append(rows, []string{b.ID, b.Database, b.Kind, map[bool]string{true: "part", false: "whole"}[b.Partial],
						strconv.Itoa(len(b.Tables)), human.Bytes(b.Size), b.By, b.Created.Local().Format("2006-01-02 15:04")})
				}
				a.table([]string{"ID", "DATABASE", "KIND", "HOLDS", "TABLES", "SIZE", "BY", "CREATED"}, rows)
				fmt.Fprintf(a.Err, "%s of %s used\n", human.Bytes(l.Used), human.Bytes(l.Max))
			})
		},
	}, &cobra.Command{
		Use:   "show ID",
		Short: "Show what a backup holds",
		Args:  idArg("bak_", "backup"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var b wire.Backup
			if err := a.call(cmd.Context(), "GET", client.Path("backups", args[0]), nil, &b); err != nil {
				return err
			}
			return a.show(b, func() { a.showBackup(b) })
		},
	}, &cobra.Command{
		Use:   "delete ID",
		Short: "Delete a backup",
		Args:  idArg("bak_", "backup"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("backups", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted %s\n", args[0])
			return nil
		},
	})

	var in wire.DatabaseRestore
	var sel selectionFlags
	var j jobFlags
	restore := &cobra.Command{
		Use:   "restore ID --to SERVER/DATABASE",
		Short: "Load a backup, or part of it, into a database",
		Long: "Loads a backup into a database that is empty, or with --replace over what it holds of the same names; what " +
			"would be lost is backed up first unless you pass --no-recovery.",
		Args: idArg("bak_", "backup"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if in.To == "" {
				return usagef("--to SERVER/DATABASE is required")
			}
			if err := checkRef(in.To); err != nil {
				return err
			}
			if err := sel.parse(); err != nil {
				return err
			}
			in.Backup, in.DatabaseSelection = args[0], sel.sel
			return a.startJob(cmd.Context(), wire.JobRestore, in, j)
		},
	}
	f := restore.Flags()
	f.StringVar(&in.To, "to", "", "database to load it into, as SERVER/DATABASE")
	sel.objects(f)
	j.flags(f)
	f.BoolVar(&in.Replace, "replace", false, "load over a database that holds something")
	f.BoolVar(&in.CreateDatabase, "create-database", false, "make the database when its server does not have it")
	f.BoolVar(&in.NoRecovery, "no-recovery", false, "do not back up what is replaced")
	c.AddCommand(restore)
	return c
}

func (a *App) showBackup(b wire.Backup) {
	p := func(k, v string) { fmt.Fprintf(a.Out, "%-10s %s\n", k+":", v) }
	p("backup", b.ID)
	p("kind", b.Kind)
	name := b.Database
	if b.Gone {
		name += " (its server's record was deleted)"
	}
	p("database", name)
	p("server", b.Engine+" "+b.Version)
	p("by", b.ByKind+" "+b.By)
	p("created", b.Created.Local().Format("2006-01-02 15:04:05"))
	p("size", human.Bytes(b.Size)+" ("+human.Bytes(b.Bytes)+" of data)")
	holds := "the whole database"
	if b.Partial {
		holds = "part of the database"
	}
	if b.WholeOnly {
		holds += "; restores whole or not at all"
	}
	p("holds", holds)
	p("tables", orDash(strings.Join(b.Tables, ", ")))
	if len(b.RowsFrom) > 0 {
		p("some rows", strings.Join(b.RowsFrom, ", "))
	}
}
