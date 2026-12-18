package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
)

// NewCommand builds the airlock command tree.
func NewCommand(a *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "airlock",
		Short:         "Manage an airlock gateway: scripts, groups, connections, credentials and tokens",
		SilenceUsage:  true,
		SilenceErrors: true,
		Args:          noArgs,
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error { return &ExitErr{Code: ExitUsage, Err: err} })
	root.PersistentFlags().StringVar(&a.server, "server", "", "airlockd URL (default: session, $AIRLOCK_SERVER or config)")
	root.PersistentFlags().BoolVar(&a.jsonOut, "json", false, "machine-readable JSON output")
	root.CompletionOptions.DisableDefaultCmd = true

	root.AddCommand(
		loginCmd(a), logoutCmd(a), whoamiCmd(a), statusCmd(a), versionCmd(a),
		scriptCmd(a), builtinCmd(a), groupCmd(a), connectionCmd(a), credentialCmd(a),
		tokenCmd(a), toolCmd(a), vaultCmd(a), breakerCmd(a),
	)
	// A noun alone prints help; unknown subcommands are usage errors.
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.HasSubCommands() && c.RunE == nil {
			c.Args = func(cmd *cobra.Command, args []string) error {
				if len(args) > 0 {
					return usagef("unknown command %q for %q", args[0], cmd.CommandPath())
				}
				return nil
			}
			c.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
		}
		for _, s := range c.Commands() {
			walk(s)
		}
	}
	walk(root)
	return root
}

func noun(use, short string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short}
}

func loginCmd(a *App) *cobra.Command {
	var tokenStdin bool
	c := &cobra.Command{
		Use:   "login",
		Short: "Save an owner token for a server",
		Long: "Saves an owner token (from airlockd owner token) for --server in ~/.config/airlock/session.json " +
			"(mode 0600). Never log in on a machine where an AI agent runs unattended.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			server := a.serverURL(nil)
			if server == "" {
				return usagef("--server URL is required")
			}
			u, err := url.Parse(server)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
				return usagef("--server must be an http(s) URL")
			}
			if u.Scheme == "http" && !isLocal(u.Hostname()) {
				fmt.Fprintln(a.Err, "warning: plain http to a non-local server sends the token unencrypted")
			}
			tok, err := a.readSecret("Owner token", "--token-stdin", tokenStdin, false)
			if err != nil {
				return err
			}
			var st api.Status
			if err := client.New(server, tok).Do(cmd.Context(), "GET", "/status", nil, &st); err != nil {
				return fmt.Errorf("login failed: %w", err)
			}
			if err := a.writeJSON("session.json", Session{Server: strings.TrimRight(server, "/"), Token: tok}); err != nil {
				return err
			}
			if err := a.writeJSON("config.json", Settings{Server: strings.TrimRight(server, "/")}); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "logged in to %s\n", server)
			return nil
		},
	}
	c.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read the owner token from stdin")
	return c
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

func logoutCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Forget the saved session",
		Args:  noArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := a.writeJSON("session.json", Session{}); err != nil {
				return err
			}
			fmt.Fprintln(a.Err, "logged out")
			return nil
		},
	}
}

func whoamiCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the server and check the session",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := a.client()
			if err != nil {
				return err
			}
			var st api.Status
			if err := c.Do(cmd.Context(), "GET", "/status", nil, &st); err != nil {
				return err
			}
			return a.show(map[string]string{"server": c.Base, "role": "owner"}, func() {
				fmt.Fprintf(a.Out, "owner at %s\n", c.Base)
			})
		},
	}
}

func statusCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Summary of the vault, catalog, connections and breakers",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st api.Status
			if err := a.call(cmd.Context(), "GET", "/status", nil, &st); err != nil {
				return err
			}
			return a.show(st, func() {
				vault := "unlocked"
				if !st.Vault.Initialized {
					vault = "not initialized"
				} else if st.Vault.Sealed {
					vault = "SEALED (airlock vault unlock)"
				}
				fmt.Fprintf(a.Out, "vault:        %s\n", vault)
				fmt.Fprintf(a.Out, "scripts:      %d\ngroups:       %d\nconnections:  %d\ncredentials:  %d\ntokens:       %d\n",
					st.Scripts, st.Groups, st.Connections, st.Credentials, st.Tokens)
				if len(st.Breakers) == 0 {
					fmt.Fprintln(a.Out, "breakers:     none open")
				}
				for _, b := range st.Breakers {
					fmt.Fprintf(a.Out, "breaker open: %s (%s since %s)\n", b.Connection, b.Reason, b.Tripped.Format("2006-01-02 15:04"))
				}
			})
		},
	}
}

func versionCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  noArgs,
		Run:   func(_ *cobra.Command, _ []string) { fmt.Fprintln(a.Out, "airlock", a.Version) },
	}
}

func vaultCmd(a *App) *cobra.Command {
	c := noun("vault", "Vault status and unlock")
	c.AddCommand(&cobra.Command{
		Use:   "status",
		Short: "Show whether the vault is unlocked",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var vs api.VaultStatus
			if err := a.call(cmd.Context(), "GET", "/vault", nil, &vs); err != nil {
				return err
			}
			return a.show(vs, func() {
				fmt.Fprintf(a.Out, "initialized: %v\nsealed:      %v\nkdf:         %s\n", vs.Initialized, vs.Sealed, orDash(vs.KDF))
			})
		},
	})
	var secretStdin bool
	unlock := &cobra.Command{
		Use:   "unlock",
		Short: "Unlock a sealed vault with its secret",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s, err := a.readSecret("Vault secret", "--secret-stdin", secretStdin, false)
			if err != nil {
				return err
			}
			var vs api.VaultStatus
			if err := a.call(cmd.Context(), "POST", "/vault/unlock", api.UnlockRequest{Secret: s}, &vs); err != nil {
				return err
			}
			fmt.Fprintln(a.Err, "vault unlocked")
			return nil
		},
	}
	unlock.Flags().BoolVar(&secretStdin, "secret-stdin", false, "read the vault secret from stdin")
	c.AddCommand(unlock)
	return c
}

func breakerCmd(a *App) *cobra.Command {
	c := noun("breaker", "Connections blocked after login failures")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List open breakers",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var bs []store.Breaker
			if err := a.call(cmd.Context(), "GET", "/breakers", nil, &bs); err != nil {
				return err
			}
			return a.show(bs, func() {
				var rows [][]string
				for _, b := range bs {
					until := "reset by hand"
					if !b.Until.IsZero() {
						until = b.Until.Format("2006-01-02 15:04")
					}
					rows = append(rows, []string{b.Connection, b.Reason, b.Tripped.Format("2006-01-02 15:04"), until})
				}
				a.table([]string{"CONNECTION", "REASON", "TRIPPED", "UNTIL"}, rows)
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "reset NAME",
		Short: "Clear a connection's breaker",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("breakers", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "breaker for %s reset\n", args[0])
			return nil
		},
	})
	return c
}

func builtinCmd(a *App) *cobra.Command {
	c := noun("builtin", "Built-in file tools (read-only, confined to a connection's roots)")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List built-in tools",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ts []struct {
				Name        string `json:"name"`
				Description string `json:"description"`
			}
			if err := a.call(cmd.Context(), "GET", "/builtins", nil, &ts); err != nil {
				return err
			}
			return a.show(ts, func() {
				var rows [][]string
				for _, t := range ts {
					rows = append(rows, []string{t.Name, firstLine(t.Description)})
				}
				a.table([]string{"NAME", "DESCRIPTION"}, rows)
			})
		},
	})
	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "Show a built-in tool's parameters",
		Args:  nameArg(scriptNameRe, "built-in"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var t map[string]any
			if err := a.call(cmd.Context(), "GET", client.Path("builtins", args[0]), nil, &t); err != nil {
				return err
			}
			return a.printJSON(t)
		},
	})
	return c
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 80 {
		s = s[:77] + "..."
	}
	return s
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func joinKV(m map[string]string) string {
	var parts []string
	for _, k := range sortedKeys(m) {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, ",")
}

// Run executes the command and returns the exit code.
func Run(ctx context.Context, a *App, args []string) int {
	cmd := NewCommand(a)
	cmd.SetArgs(args)
	err := cmd.ExecuteContext(ctx)
	if err != nil && !errors.Is(err, errQuiet) {
		fmt.Fprintln(a.Err, "airlock:", err)
	}
	return ExitCode(err)
}
