package cli

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// NewCommand builds the airlock command tree.
func NewCommand(a *App) *cobra.Command {
	root := &cobra.Command{
		Use:           "airlock",
		Short:         "Manage an airlock gateway: scripts, connections, credentials and tokens",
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

	root.AddCommand(
		loginCmd(a), logoutCmd(a), whoamiCmd(a), statusCmd(a), versionCmd(a),
		scriptCmd(a), builtinCmd(a), tagCmd(a), connectionCmd(a), secretCmd(a), credentialCmd(a),
		dbserverCmd(a), policyCmd(a), databaseCmd(a), backupCmd(a), jobCmd(a),
		tokenCmd(a), toolCmd(a), targetCmd(a), vaultCmd(a), auditCmd(a), useCmd(a), mcpCmd(a),
		tunnelCmd(a), sshkeyCmd(a), sshcertCmd(a), shellCmd(a), recordingCmd(a), settingsCmd(a),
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
	a.applyRole(root)
	registerCompletions(a, root)
	return root
}

func noun(use, short string) *cobra.Command {
	return &cobra.Command{Use: use, Short: short}
}

func loginCmd(a *App) *cobra.Command {
	var tokenStdin bool
	c := &cobra.Command{
		Use:   "login",
		Short: "Sign in to a server (approve in the web GUI, or use an owner token)",
		Long: "Signs in to --server and saves the session in ~/.config/airlock/session.json (mode 0600). " +
			"By default it is a device login: it prints a link and a code, and waits while you approve it in " +
			"the web GUI; the CLI session lasts at most 12 hours. " +
			"With --token-stdin it reads an owner token from airlockd owner token instead, for gateways without the GUI. " +
			"Never log in on a machine where an AI agent runs unattended.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			server, err := checkServer(a.serverURL(nil))
			if err != nil {
				return err
			}
			if u, _ := url.Parse(server); u.Scheme == "http" && !isLocal(u.Hostname()) {
				fmt.Fprintln(a.Err, "warning: plain http to a non-local server sends the token unencrypted")
			}
			sess := Session{Server: server, Kind: store.TokenOwner}
			if tokenStdin {
				if sess.Token, err = a.readSecret("Owner token", "--token-stdin", tokenStdin, false); err != nil {
					return err
				}
			} else if sess, err = a.deviceLogin(cmd.Context(), server); err != nil {
				return err
			}
			var info wire.SessionInfo
			if err := client.New(server, sess.Token).Do(cmd.Context(), "GET", "/session", nil, &info); err != nil {
				return fmt.Errorf("login failed: %w", err)
			}
			sess.Kind, sess.Expires = info.Kind, info.Expires
			if err := a.writeJSON("session.json", sess); err != nil {
				return err
			}
			// Keep the rest of the settings, such as the default token.
			var st Settings
			_ = a.readJSON("config.json", &st)
			st.Server = server
			if err := a.writeJSON("config.json", st); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "logged in to %s%s\n", server, untilText(sess.Expires))
			return nil
		},
	}
	c.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read an owner token from stdin instead of approving in the browser")
	return c
}

// deviceLogin runs the device flow: show the link and code, then poll
// until the owner approves or denies it in the GUI, or it expires.
func (a *App) deviceLogin(ctx context.Context, server string) (Session, error) {
	host, _ := os.Hostname()
	name := "airlock CLI"
	if host != "" {
		name += " on " + host
	}
	dc, err := client.StartDevice(ctx, server, name)
	if err != nil {
		// A 404 here means no GUI, not a missing resource.
		return Session{}, &ExitErr{Code: ExitError, Err: fmt.Errorf("login failed: %w", err)}
	}
	fmt.Fprintf(a.Err, "To approve this login, open:\n\n  %s\n\nand check that it shows the code %s (or open %s and enter it).\nWaiting for approval...\n",
		dc.VerificationURIComplete, dc.UserCode, dc.VerificationURI)
	interval := time.Duration(max(dc.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(dc.ExpiresIn) * time.Second)
	for {
		select {
		case <-ctx.Done():
			return Session{}, ctx.Err()
		case <-time.After(interval):
		}
		tok, outcome, err := client.PollDevice(ctx, server, dc.DeviceCode)
		if err != nil {
			return Session{}, fmt.Errorf("login failed: %w", err)
		}
		switch outcome {
		case "":
			return Session{Server: server, Token: tok.AccessToken, Kind: store.TokenCLI, Expires: tok.Expires}, nil
		case "slow_down":
			interval += 5 * time.Second
		case "access_denied":
			return Session{}, &ExitErr{Code: ExitDenied, Err: errors.New("login denied in the browser")}
		case "expired_token":
			return Session{}, &ExitErr{Code: ExitDenied, Err: errors.New("the code expired before it was approved; run airlock login again")}
		}
		if time.Now().After(deadline) {
			return Session{}, &ExitErr{Code: ExitDenied, Err: errors.New("the code expired before it was approved; run airlock login again")}
		}
	}
}

func untilText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return " until " + t.Local().Format("2006-01-02 15:04")
}

func isLocal(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// checkServer validates a server URL and drops a trailing slash.
func checkServer(server string) (string, error) {
	if server == "" {
		return "", usagef("--server URL is required")
	}
	u, err := url.Parse(server)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", usagef("--server must be an http(s) URL")
	}
	return strings.TrimRight(server, "/"), nil
}

func logoutCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "logout",
		Short: "Forget the saved session, and end it on the server if it is a CLI session",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var sess Session
			if err := a.readJSON("session.json", &sess); err == nil && sess.Token != "" && sess.Kind == store.TokenCLI {
				// Best effort: the session ends on the server too. An owner
				// token stays valid until revoked.
				if err := client.New(sess.Server, sess.Token).Do(cmd.Context(), "DELETE", "/session", nil, nil); err != nil {
					fmt.Fprintf(a.Err, "warning: the server did not end the session (%v); it expires on its own\n", err)
				}
			}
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
			if p, name, source, ok, err := a.chosenSaved(""); err != nil {
				return err
			} else if ok {
				return a.show(map[string]any{"server": p.Server, "kind": "agent", "token": name, "from": source}, func() {
					fmt.Fprintf(a.Out, "saved agent token %s at %s (from %s)\n", name, p.Server, source)
				})
			}
			c, err := a.client()
			if err != nil {
				return err
			}
			var info wire.SessionInfo
			if err := c.Do(cmd.Context(), "GET", "/session", nil, &info); err != nil {
				return err
			}
			out := map[string]any{"server": c.Base, "kind": info.Kind, "token": info.Name}
			if !info.Expires.IsZero() {
				out["expires"] = info.Expires
			}
			return a.show(out, func() {
				what := "owner token " + info.Name
				if info.Kind == store.TokenCLI {
					what = "CLI session " + info.Name
				}
				fmt.Fprintf(a.Out, "%s at %s%s\n", what, c.Base, untilText(info.Expires))
			})
		},
	}
}

func statusCmd(a *App) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Summary of the vault, catalog and blocked connections",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var st wire.Status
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
				fmt.Fprintf(a.Out, "scripts:      %d\nconnections:  %d\ncredentials:  %d\ntokens:       %d\n",
					st.Scripts, st.Connections, st.Credentials, st.Tokens)
				if len(st.Breakers) == 0 {
					fmt.Fprintln(a.Out, "blocked:      none")
				}
				for _, b := range st.Breakers {
					fmt.Fprintf(a.Out, "blocked:      %s (%s)\n", b.Connection, blockedText(b))
				}
				if e := st.SSHEndpoint; e != nil {
					accepts := ""
					if e.Accepts() != "keys and certificates" {
						accepts = ", " + e.Accepts()
					}
					fmt.Fprintf(a.Out, "ssh endpoint: %s, host key %s%s\n", e.Listen, e.Fingerprint, accepts)
					if e.CAFingerprint != "" {
						fmt.Fprintf(a.Out, "ssh certs:    signed by %s\n", e.CAFingerprint)
					}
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
			var vs wire.VaultStatus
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
			var vs wire.VaultStatus
			if err := a.call(cmd.Context(), "POST", "/vault/unlock", wire.UnlockRequest{Secret: s}, &vs); err != nil {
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

func builtinCmd(a *App) *cobra.Command {
	c := noun("builtin", "Built-in file tools (read-only, confined to a connection's roots)")
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List built-in tools",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ts []struct {
				Name        string   `json:"name"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
			}
			if err := a.call(cmd.Context(), "GET", "/builtins", nil, &ts); err != nil {
				return err
			}
			return a.show(ts, func() {
				var rows [][]string
				for _, t := range ts {
					rows = append(rows, []string{t.Name, orDash(strings.Join(t.Tags, " ")), firstLine(t.Description)})
				}
				a.table([]string{"NAME", "TAGS", "DESCRIPTION"}, rows)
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
