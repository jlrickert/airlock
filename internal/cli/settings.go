package cli

import (
	"fmt"
	"strconv"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/store"
)

// settingsCmd is "airlock settings": the GUI's look and what a new
// connection starts with.
func settingsCmd(a *App) *cobra.Command {
	c := noun("settings", "Defaults for new connections, and the GUI's theme and scheme")

	c.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show the settings",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st store.Settings
			if err := a.call(cmd.Context(), "GET", "/settings", nil, &st); err != nil {
				return err
			}
			return a.show(st, func() { a.showSettings(st) })
		},
	})

	var theme, scheme, mode, user, cred string
	var port int
	set := &cobra.Command{
		Use:   "set",
		Short: "Change settings; flags not given keep their value",
		Long: `Change settings; flags not given keep their value.

New connection defaults: A connection created with the CLI or the API takes the runner mode,
user, port and credential when it leaves them out. An empty value (--user "") clears one.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !localChanged(cmd) {
				return usagef("nothing to change")
			}
			var st store.Settings
			if err := a.call(cmd.Context(), "GET", "/settings", nil, &st); err != nil {
				return err
			}
			fl, d := cmd.Flags(), &st.NewConnection
			if fl.Changed("theme") {
				st.Theme = theme
			}
			if fl.Changed("scheme") {
				st.Scheme = scheme
			}
			if fl.Changed("runner-mode") {
				d.RunnerMode = mode
			}
			if fl.Changed("user") {
				d.User = user
			}
			if fl.Changed("port") {
				d.Port = port
			}
			if fl.Changed("credential") {
				d.Credential = cred
			}
			if err := a.call(cmd.Context(), "PUT", "/settings", st, &st); err != nil {
				return err
			}
			return a.show(st, func() { a.showSettings(st) })
		},
	}
	f := set.Flags()
	f.StringVar(&theme, "theme", "", "airlock, kanagawa or kanagawa-dragon")
	f.StringVar(&scheme, "scheme", "", "system, light or dark")
	f.StringVar(&mode, "runner-mode", "", "new connections' runner mode: kept, ephemeral or none")
	f.StringVar(&user, "user", "", "new connections' login user")
	f.IntVar(&port, "port", 0, "new connections' SSH port (0 for 22)")
	f.StringVar(&cred, "credential", "", "new connections' credential")
	c.AddCommand(set)
	return c
}

func (a *App) showSettings(st store.Settings) {
	p := func(k, v string) { fmt.Fprintf(a.Out, "%-26s %s\n", k+":", v) }
	d := st.NewConnection
	p("theme", st.Theme)
	p("scheme", st.Scheme)
	p("new connections: runner", orDash(d.RunnerMode))
	p("new connections: user", orDash(d.User))
	port := "-"
	if d.Port != 0 {
		port = strconv.Itoa(d.Port)
	}
	p("new connections: port", port)
	p("new connections: credential", orDash(d.Credential))
}
