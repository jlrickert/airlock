package cli

import (
	"fmt"
	"strconv"
	"strings"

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
	var allowShell bool
	var addTag, rmTag, setR, unsetR []string
	set := &cobra.Command{
		Use:   "set",
		Short: "Change settings; flags not given keep their value",
		Long: `Change settings; flags not given keep their value.

New connection defaults: the GUI's New connection form starts from all of
them. A connection created with the CLI or the API takes the runner mode,
user, port and credential when it leaves them out; tags and roots
only ever come from what it gives, and so do shells. An empty value (--user "") clears one.`,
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
			if fl.Changed("allow-shell") {
				d.AllowShell = allowShell
			}
			var err error
			if d.Tags, err = editList(d.Tags, addTag, rmTag, "tag"); err != nil {
				return err
			}
			if d.Roots, err = editMap(d.Roots, setR, unsetR, "root"); err != nil {
				return err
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
	f.BoolVar(&allowShell, "allow-shell", false, "new connections in the GUI start with shells allowed")
	f.StringArrayVar(&addTag, "add-tag", nil, "tag new connections in the GUI start with (repeatable)")
	f.StringArrayVar(&rmTag, "remove-tag", nil, "tag to drop from the defaults (repeatable)")
	f.StringArrayVar(&setR, "set-root", nil, "root NAME=/abs/path new connections in the GUI start with (repeatable)")
	f.StringArrayVar(&unsetR, "unset-root", nil, "root to drop from the defaults (repeatable)")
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
	p("new connections: tags", orDash(strings.Join(d.Tags, " ")))
	p("new connections: roots", orDash(joinKV(d.Roots)))
	p("new connections: shells", map[bool]string{true: "allowed", false: "-"}[d.AllowShell])
}
