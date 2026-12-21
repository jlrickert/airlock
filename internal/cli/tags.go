package cli

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/store"
)

// tagCmd lists the tags in use, so they can be picked instead of
// remembered.
func tagCmd(a *App) *cobra.Command {
	c := noun("tag", "Tags on connections and tools, which tokens allow and deny by")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List every tag in use, with the connections and tools that have it",
		Long: `List every tag in use, with how many connections and tools have it.

AUTO marks a tag airlock gives a tool itself: script or builtin, the
script's type (shell, python, ...), and writes for a tool that writes.
A token reaches what it allows by name or by any of its tags, minus what
it denies by name or tag (deny wins), e.g.
  airlock token create ops --all-connections --deny-tag prod --tool-tag ops --deny-tool-tag writes`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var tags []store.TagUse
			if err := a.call(cmd.Context(), "GET", "/tags", nil, &tags); err != nil {
				return err
			}
			return a.show(tags, func() {
				if len(tags) == 0 {
					fmt.Fprintln(a.Out, "no tags")
					return
				}
				var rows [][]string
				for _, t := range tags {
					auto := "-"
					if t.Auto {
						auto = "yes"
					}
					rows = append(rows, []string{t.Tag, count(t.Connections), count(t.Tools), auto})
				}
				a.table([]string{"TAG", "CONNECTIONS", "TOOLS", "AUTO"}, rows)
			})
		},
	})
	return c
}

// count shows how many names there are and, when few, which.
func count(names []string) string {
	switch {
	case len(names) == 0:
		return "-"
	case len(names) <= 3:
		return strconv.Itoa(len(names)) + " (" + strings.Join(names, " ") + ")"
	}
	return strconv.Itoa(len(names))
}
