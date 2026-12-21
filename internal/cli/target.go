package cli

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/store"
)

// targetCmd lists what tools can run on. "Target" is the agents' word for
// a connection: its name, description and tags, never how it is reached.
func targetCmd(a *App) *cobra.Command {
	c := noun("target", "Where tools can run, as an agent sees it")
	var tags []string
	var tokenName string
	list := &cobra.Command{
		Use:   "list",
		Short: "List targets with their tags and tools",
		Long: `List the targets tools can run on.

With an agent token (--token-name, or the saved token this folder uses when nobody
is logged in) this is the token's own list, what list_targets returns to an
MCP client: names, descriptions, tags and tools, and the services
airlock tunnel open --service can reach. Logged in as the owner it
lists every connection the same way (airlock connection list shows more).`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			type target struct {
				Name        string   `json:"name"`
				Description string   `json:"description,omitempty"`
				Tags        []string `json:"tags,omitempty"`
				Tools       []string `json:"tools"`
				Services    []struct {
					Name        string `json:"name"`
					Description string `json:"description,omitempty"`
				} `json:"services,omitempty"`
			}
			var out struct {
				Targets []target `json:"targets"`
			}
			p, _, _, agent, err := a.chosenSaved(tokenName)
			if err != nil {
				return err
			}
			if agent {
				cs, err := a.agentSession(cmd.Context(), p)
				if err != nil {
					return err
				}
				defer func() { _ = cs.Close() }()
				raw, err := agentTargets(cmd.Context(), cs, tags)
				if err != nil {
					return err
				}
				if a.jsonOut {
					fmt.Fprintln(a.Out, strings.TrimRight(string(raw), "\n"))
					return nil
				}
				if err := json.Unmarshal(raw, &out); err != nil {
					return err
				}
			} else {
				var conns []store.Connection
				if err := a.call(cmd.Context(), "GET", "/connections", nil, &conns); err != nil {
					return err
				}
				out.Targets = []target{}
				for _, cn := range conns {
					if cn.HasAnyTag(tags) {
						t := target{Name: cn.Name, Description: cn.Description, Tags: cn.Tags}
						for _, sn := range slices.Sorted(maps.Keys(cn.Services)) {
							t.Services = append(t.Services, struct {
								Name        string `json:"name"`
								Description string `json:"description,omitempty"`
							}{sn, cn.Services[sn].Description})
						}
						out.Targets = append(out.Targets, t)
					}
				}
				if a.jsonOut {
					return a.printJSON(out)
				}
			}
			var rows [][]string
			for _, t := range out.Targets {
				row := []string{t.Name, orDash(strings.Join(t.Tags, " ")), briefly(t.Description, 50)}
				if agent {
					row = append(row, strings.Join(t.Tools, " "))
				}
				var svcs []string
				for _, sv := range t.Services {
					svcs = append(svcs, sv.Name)
				}
				rows = append(rows, append(row, orDash(strings.Join(svcs, " "))))
			}
			header := []string{"NAME", "TAGS", "DESCRIPTION"}
			if agent {
				header = append(header, "TOOLS")
			}
			header = append(header, "SERVICES")
			a.table(header, rows)
			return nil
		},
	}
	list.Flags().StringArrayVar(&tags, "tag", nil, "only targets with this tag (repeatable; any of them)")
	list.Flags().StringVar(&tokenName, "token-name", "", "use this saved agent token")
	c.AddCommand(list)
	return c
}
