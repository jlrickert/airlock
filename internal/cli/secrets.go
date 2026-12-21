package cli

import (
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// secretCmd is "airlock secret": values a connection's scripts get as
// AIRLOCK_SECRET_NAME, stored sealed and never shown again.
func secretCmd(a *App) *cobra.Command {
	c := noun("secret", "Values a connection's scripts get as AIRLOCK_SECRET_NAME; set and replaced, never read back")
	var conn string
	need := func() error {
		if conn == "" {
			return usagef("--connection CONN is required")
		}
		if !resourceNameRe.MatchString(conn) {
			return usagef("connection name %q must match %s", conn, resourceNameRe)
		}
		return nil
	}
	c.PersistentFlags().StringVar(&conn, "connection", "", "the connection the secret belongs to")

	var fromStdin bool
	set := &cobra.Command{
		Use:   "set NAME --connection CONN",
		Short: "Set or replace a secret (the value from a prompt or --stdin)",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usagef("expected one secret name (the value comes from a prompt or --stdin)")
			}
			return nameArg(spec.VarNameRe, "secret")(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := need(); err != nil {
				return err
			}
			v, err := a.readSecret("Value of "+args[0], "--stdin", fromStdin, true)
			if err != nil {
				return err
			}
			var cn store.Connection
			if err := a.call(cmd.Context(), "PUT", client.Path("connections", conn, "secrets", args[0]), wire.SecretSet{Value: v}, &cn); err != nil {
				return err
			}
			return a.show(secretList(cn), func() { fmt.Fprintf(a.Err, "set %s on %s\n", args[0], conn) })
		},
	}
	set.Flags().BoolVar(&fromStdin, "stdin", false, "read the value from stdin (one line)")
	c.AddCommand(set)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME --connection CONN",
		Short: "Delete a secret",
		Args:  nameArg(spec.VarNameRe, "secret"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := need(); err != nil {
				return err
			}
			if err := a.call(cmd.Context(), "DELETE", client.Path("connections", conn, "secrets", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted %s from %s\n", args[0], conn)
			return nil
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "list --connection CONN",
		Short: "List a connection's secrets: names and when each was set",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := need(); err != nil {
				return err
			}
			var cn store.Connection
			if err := a.call(cmd.Context(), "GET", client.Path("connections", conn), nil, &cn); err != nil {
				return err
			}
			list := secretList(cn)
			return a.show(list, func() {
				if len(list) == 0 {
					fmt.Fprintf(a.Err, "%s has no secrets\n", cn.Name)
					return
				}
				for _, s := range list {
					fmt.Fprintf(a.Out, "%-24s set %s\n", s.Name, s.Set.Local().Format("2006-01-02 15:04"))
				}
			})
		},
	})
	return c
}

// secretInfo is one secret as listed: never its value.
type secretInfo struct {
	Name string    `json:"name"`
	Set  time.Time `json:"set"`
}

func secretList(c store.Connection) []secretInfo {
	out := []secretInfo{}
	for _, n := range slices.Sorted(maps.Keys(c.Secrets)) {
		out = append(out, secretInfo{Name: n, Set: c.Secrets[n]})
	}
	return out
}
