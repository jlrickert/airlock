package cli

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

const patternHelp = "a name (users, audit.log), a glob (pay_*) or a regular expression between slashes (/^log_/)"

// refArg checks that each of n arguments names a database.
func refArg(n int, usage string) cobra.PositionalArgs {
	return func(_ *cobra.Command, args []string) error {
		if len(args) != n {
			return usagef("%s", usage)
		}
		for _, s := range args {
			if err := checkRef(s); err != nil {
				return err
			}
		}
		return nil
	}
}

func checkRef(s string) error {
	if _, err := store.ParseDatabaseRef(s); err != nil {
		return usagef("%q is not a database: write SERVER/DATABASE", s)
	}
	return nil
}

func databaseCmd(a *App) *cobra.Command {
	c := noun("database", "Databases on your database servers: list, make, transfer, back up, drop")
	c.Long = "A database is named SERVER/DATABASE: the server's name in airlock (see airlock dbserver), and its own name there. Nothing " +
		"is recorded of it first, so a transfer into a name the server does not have only needs --create-database."

	c.AddCommand(&cobra.Command{
		Use:   "list [SERVER]",
		Short: "List the databases on a server, or on every one",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}
			return nameArg(resourceNameRe, "database server")(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			servers := args
			if len(args) == 0 {
				var all []store.DatabaseServer
				if err := a.call(cmd.Context(), "GET", "/dbservers", nil, &all); err != nil {
					return err
				}
				for _, d := range all {
					servers = append(servers, d.Name)
				}
			}
			got := []wire.ServerDatabases{}
			failed := 0
			for _, name := range servers {
				var one wire.ServerDatabases
				if err := a.call(cmd.Context(), "GET", client.Path("dbservers", name, "databases"), nil, &one); err != nil {
					// One server that is down does not hide the others.
					if len(args) > 0 || cmd.Context().Err() != nil {
						return err
					}
					fmt.Fprintf(a.Err, "%s: %v\n", name, err)
					failed++
					continue
				}
				got = append(got, one)
			}
			if err := a.show(got, func() {
				var rows [][]string
				for _, s := range got {
					for _, d := range s.Databases {
						rows = append(rows, []string{store.DatabaseRef{Server: s.Server, Name: d.Name}.String(), s.Engine, human.Bytes(d.Bytes)})
					}
				}
				a.table([]string{"DATABASE", "ENGINE", "SIZE"}, rows)
			}); err != nil {
				return err
			}
			if failed > 0 {
				return &ExitErr{Code: ExitError, Err: errors.New("not every server answered")}
			}
			return nil
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "inspect SERVER/DATABASE",
		Short: "List the tables and views a database holds",
		Args:  refArg(1, "give one database, as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out wire.DatabaseContents
			if err := a.call(cmd.Context(), "GET", "/databases/contents?database="+url.QueryEscape(args[0]), nil, &out); err != nil {
				return err
			}
			return a.show(out, func() { a.showContents(out) })
		},
	}, &cobra.Command{
		Use:   "rules SERVER/DATABASE",
		Short: "Show the policies about a database, and which tokens may use it",
		Args:  refArg(1, "give one database, as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out wire.DatabaseRules
			if err := a.call(cmd.Context(), "GET", "/databases/rules?database="+url.QueryEscape(args[0]), nil, &out); err != nil {
				return err
			}
			return a.show(out, func() { a.showRules(out) })
		},
	}, &cobra.Command{
		Use:   "create SERVER/DATABASE",
		Short: "Make an empty database",
		Args:  refArg(1, "give one database, as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := wire.DatabaseMake{Database: args[0]}
			if err := a.call(cmd.Context(), "POST", "/databases", in, nil); err != nil {
				return err
			}
			return a.show(in, func() { fmt.Fprintf(a.Err, "made %s\n", args[0]) })
		},
	})

	var drop wire.DatabaseDrop
	var j jobFlags
	dropCmd := &cobra.Command{
		Use:   "drop SERVER/DATABASE",
		Short: "Drop a database, once a backup of all it holds is kept",
		Long: "Backs up all the database holds (see airlock backup list), and then drops it. Pass --no-recovery to drop it without. " +
			"A PostgreSQL server drops no database that others are connected to.",
		Args: refArg(1, "give one database, as SERVER/DATABASE"),
		RunE: func(cmd *cobra.Command, args []string) error {
			drop.Database = args[0]
			return a.startJob(cmd.Context(), wire.JobDrop, drop, j)
		},
	}
	j.flags(dropCmd.Flags())
	dropCmd.Flags().BoolVar(&drop.NoRecovery, "no-recovery", false, "do not back it up first")
	c.AddCommand(dropCmd, transferCmd(a), backUpCmd(a))
	return c
}

func (a *App) showRules(r wire.DatabaseRules) {
	if len(r.Policies) == 0 {
		fmt.Fprintln(a.Out, "no policy is about it")
	}
	for _, p := range r.Policies {
		fmt.Fprintf(a.Out, "policy %s: %s\n", p.Name, policyText(p))
	}
	if len(r.Uses) == 0 {
		fmt.Fprintln(a.Out, "no agent token may use it")
		return
	}
	fmt.Fprintln(a.Out)
	var rows [][]string
	for _, u := range r.Uses {
		may := strings.Join(u.Actions, ", ")
		for i, o := range u.Offers {
			if i > 0 {
				may += "; "
			}
			may += o.String()
		}
		rows = append(rows, []string{u.Token, orDash(may), map[bool]string{true: "some", false: "-"}[u.Limited]})
	}
	a.table([]string{"TOKEN", "MAY", "KEPT FROM IT"}, rows)
	for _, u := range r.Uses {
		for _, r := range u.Refused {
			fmt.Fprintf(a.Out, "note: %s is granted %s, but something is kept from it here, so it is refused\n", u.Token, r)
		}
		for _, w := range u.Around {
			fmt.Fprintf(a.Out, "check: %s also has %s, which may reach what is kept from it\n", u.Token, w)
		}
	}
}

func orDefault(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (a *App) showContents(d wire.DatabaseContents) {
	fmt.Fprintf(a.Out, "%s, %s %s\n\n", d.Database, d.Engine, d.Version)
	var rows [][]string
	for _, t := range d.Tables {
		rows = append(rows, []string{t.Name, strconv.FormatInt(t.Rows, 10), human.Bytes(t.Bytes), strconv.Itoa(len(t.Columns)),
			orDash(t.Withheld), orDash(strings.Join(t.PartOf, ", "))})
	}
	a.table([]string{"TABLE", "ROWS (ABOUT)", "SIZE", "COLUMNS", "AGENTS", "PART OF"}, rows)
	for _, l := range []struct {
		what string
		list []string
	}{{"views", d.Views}, {"routines", d.Routines}, {"events", d.Events}} {
		if len(l.list) > 0 {
			fmt.Fprintf(a.Out, "\n%s: %s\n", l.what, strings.Join(l.list, ", "))
		}
	}
}
