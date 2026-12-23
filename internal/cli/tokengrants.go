package cli

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
)

// grantText says what a database grant gives: "read, backup: shop on test;
// never tables users".
func grantText(g store.DatabaseGrant) string {
	out := strings.Join(g.Actions, ", ") + ": " + onDatabases(g.Servers, g.Databases)
	if len(g.Tables) > 0 {
		out += "; only tables " + strings.Join(g.Tables, ", ")
	}
	if len(g.DenyTables) > 0 {
		out += "; never tables " + strings.Join(g.DenyTables, ", ")
	}
	return out
}

func tokenGrantCmd(a *App) *cobra.Command {
	var g store.DatabaseGrant
	c := &cobra.Command{
		Use:   "grant NAME --action ACTION --dbserver SERVER [--database PATTERN]",
		Short: "On the gateway: let a token use databases",
		Long: "Adds a grant: what the token may do with which databases on which servers, and with which of their tables. Any action also " +
			"lets it list what the database holds.\n\n" +
			"  read    transfer out of it\n  backup  back it up, and restore its backups elsewhere\n  write   transfer and restore into it\n" +
			"  create  make a database of that name\n  drop    drop it, after a backup\n\n" +
			"A deny in any grant wins, and what a policy denies stays denied whatever a grant says (see airlock policy). A token that " +
			"may not take every table of a database may not change it, nor have a shell or a tunnel that reaches its server.",
		Args: nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(g.Actions) == 0 || !g.Servers.Selects() {
				return usagef("give --action, and --dbserver, --dbserver-tag or --all-dbservers")
			}
			return a.editGrants(cmd, args[0], func(l []store.DatabaseGrant) ([]store.DatabaseGrant, error) { return append(l, g), nil })
		},
	}
	f := c.Flags()
	f.StringSliceVar(&g.Actions, "action", nil, strings.Join(store.DBActions(), ", ")+" (repeatable)")
	serverScopeFlags(f, &g.Servers)
	f.StringArrayVar(&g.Databases, "database", nil, "only databases of this name: "+databasePatternHelp+" (repeatable; default all, new ones too)")
	f.StringArrayVar(&g.Tables, "table", nil, "only this table: "+patternHelp+" (repeatable; default all)")
	f.StringArrayVar(&g.DenyTables, "deny-table", nil, "never this table; deny wins (repeatable)")
	return c
}

func tokenUngrantCmd(a *App) *cobra.Command {
	var all bool
	var number int
	c := &cobra.Command{
		Use:   "ungrant NAME --number N",
		Short: "On the gateway: take a database grant back (numbered as token show does)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if all == (number != 0) {
				return usagef("give --number N, as airlock token show %s numbers them, or --all", args[0])
			}
			return a.editGrants(cmd, args[0], func(l []store.DatabaseGrant) ([]store.DatabaseGrant, error) {
				if all {
					return nil, nil
				}
				if number < 1 || number > len(l) {
					return nil, usagef("%s has no database grant %s", args[0], strconv.Itoa(number))
				}
				return slices.Delete(l, number-1, number), nil
			})
		},
	}
	c.Flags().IntVar(&number, "number", 0, "the grant's number")
	c.Flags().BoolVar(&all, "all", false, "every database grant of the token")
	return c
}

func (a *App) editGrants(cmd *cobra.Command, name string, edit func([]store.DatabaseGrant) ([]store.DatabaseGrant, error)) error {
	var t store.Token
	if err := a.call(cmd.Context(), "GET", client.Path("tokens", name), nil, &t); err != nil {
		return err
	}
	var err error
	if t.Databases, err = edit(t.Databases); err != nil {
		return err
	}
	if err := a.call(cmd.Context(), "PUT", client.Path("tokens", name), t, &t); err != nil {
		return err
	}
	return a.show(t, func() {
		a.showToken(t)
		if len(t.Databases) == 0 {
			fmt.Fprintf(a.Err, "%s may use no databases\n", name)
		}
	})
}
