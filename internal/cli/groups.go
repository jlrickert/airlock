package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
)

// editList applies --add-X and --remove-X flags to a list, keeping order
// and refusing to remove what is not there.
func editList[T comparable](list, add, remove []T, what string) ([]T, error) {
	out := slices.Clone(list)
	for _, r := range remove {
		i := slices.Index(out, r)
		if i < 0 {
			return nil, usagef("%s %v is not set", what, r)
		}
		out = slices.Delete(out, i, i+1)
	}
	for _, x := range add {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out, nil
}

// editMap applies --set-X K=V and --unset-X K flags to a map.
func editMap(m map[string]string, set, unset []string, what string) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for _, k := range unset {
		if _, ok := out[k]; !ok {
			return nil, usagef("%s %q is not set", what, k)
		}
		delete(out, k)
	}
	add, err := kv(set, what)
	if err != nil {
		return nil, err
	}
	for k, v := range add {
		out[k] = v
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func groupCmd(a *App) *cobra.Command {
	c := noun("group", "Groups of scripts and built-ins assigned to connections")

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List groups",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var gs []store.Group
			if err := a.call(cmd.Context(), "GET", "/groups", nil, &gs); err != nil {
				return err
			}
			return a.show(gs, func() {
				var rows [][]string
				for _, g := range gs {
					rows = append(rows, []string{g.Name, orDash(strings.Join(g.Scripts, ",")), orDash(strings.Join(g.Builtins, ",")), orDash(g.Description)})
				}
				a.table([]string{"NAME", "SCRIPTS", "BUILTINS", "DESCRIPTION"}, rows)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "Show a group",
		Args:  nameArg(resourceNameRe, "group"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var g store.Group
			if err := a.call(cmd.Context(), "GET", client.Path("groups", args[0]), nil, &g); err != nil {
				return err
			}
			return a.show(g, func() { a.showGroup(g) })
		},
	})

	var scripts, builtins []string
	var desc string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create a group",
		Args:  nameArg(resourceNameRe, "group"),
		RunE: func(cmd *cobra.Command, args []string) error {
			in := store.Group{Name: args[0], Description: desc, Scripts: nonNilS(scripts), Builtins: nonNilS(builtins)}
			var g store.Group
			if err := a.call(cmd.Context(), "POST", "/groups", in, &g); err != nil {
				return err
			}
			return a.show(g, func() { fmt.Fprintf(a.Err, "created group %s\n", g.Name) })
		},
	}
	create.Flags().StringArrayVar(&scripts, "script", nil, "script to include (repeatable)")
	create.Flags().StringArrayVar(&builtins, "builtin", nil, "built-in tool to include (repeatable)")
	create.Flags().StringVar(&desc, "description", "", "description")
	c.AddCommand(create)

	var addS, rmS, addB, rmB []string
	var uDesc string
	update := &cobra.Command{
		Use:   "update NAME",
		Short: "Add or remove scripts and built-ins",
		Args:  nameArg(resourceNameRe, "group"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(addS)+len(rmS)+len(addB)+len(rmB) == 0 && !cmd.Flags().Changed("description") {
				return usagef("nothing to change")
			}
			var g store.Group
			if err := a.call(cmd.Context(), "GET", client.Path("groups", args[0]), nil, &g); err != nil {
				return err
			}
			var err error
			if g.Scripts, err = editList(g.Scripts, addS, rmS, "script"); err != nil {
				return err
			}
			if g.Builtins, err = editList(g.Builtins, addB, rmB, "built-in"); err != nil {
				return err
			}
			if cmd.Flags().Changed("description") {
				g.Description = uDesc
			}
			g.Scripts, g.Builtins = nonNilS(g.Scripts), nonNilS(g.Builtins)
			if err := a.call(cmd.Context(), "PUT", client.Path("groups", args[0]), g, &g); err != nil {
				return err
			}
			return a.show(g, func() { a.showGroup(g) })
		},
	}
	update.Flags().StringArrayVar(&addS, "add-script", nil, "script to add (repeatable)")
	update.Flags().StringArrayVar(&rmS, "remove-script", nil, "script to remove (repeatable)")
	update.Flags().StringArrayVar(&addB, "add-builtin", nil, "built-in to add (repeatable)")
	update.Flags().StringArrayVar(&rmB, "remove-builtin", nil, "built-in to remove (repeatable)")
	update.Flags().StringVar(&uDesc, "description", "", "new description")
	c.AddCommand(update)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a group (refused while a connection uses it)",
		Args:  nameArg(resourceNameRe, "group"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("groups", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted group %s\n", args[0])
			return nil
		},
	})
	return c
}

func (a *App) showGroup(g store.Group) {
	fmt.Fprintf(a.Out, "name:        %s\n", g.Name)
	fmt.Fprintf(a.Out, "description: %s\n", orDash(g.Description))
	fmt.Fprintf(a.Out, "scripts:     %s\n", orDash(strings.Join(g.Scripts, ", ")))
	fmt.Fprintf(a.Out, "builtins:    %s\n", orDash(strings.Join(g.Builtins, ", ")))
}

func nonNilS(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// localChanged reports whether any of the command's own flags (not the
// global ones) was given.
func localChanged(cmd *cobra.Command) bool {
	changed := false
	cmd.LocalFlags().VisitAll(func(f *pflag.Flag) { changed = changed || f.Changed })
	return changed
}
