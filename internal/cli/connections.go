package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/jlrickert/cli-toolkit/toolkit"
	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// pinHostKey fetches the server's host key and checks it against want, or
// asks on a terminal. It returns the key to pin.
func (a *App) pinHostKey(ctx context.Context, name, host string, port int, want string) (string, error) {
	var hk wire.HostKey
	if err := a.call(ctx, "POST", "/hostkeys", wire.HostKeyRequest{Host: host, Port: port}, &hk); err != nil {
		return "", fmt.Errorf("reading the host key of %s: %w", name, err)
	}
	if want != "" {
		if want != hk.Fingerprint {
			return "", &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: host key fingerprint is %s, expected %s; not pinned", name, hk.Fingerprint, want)}
		}
		return hk.HostKey, nil
	}
	fmt.Fprintf(a.Err, "%s (%s port %d) presents host key\n  %s\n", name, host, port, hk.Fingerprint)
	okk, err := a.confirm("Pin this host key?", "pass --host-key-fingerprint SHA256:… after checking it out of band")
	if err != nil {
		return "", err
	}
	if !okk {
		return "", &ExitErr{Code: ExitError, Err: errors.New("host key not confirmed; nothing changed")}
	}
	return hk.HostKey, nil
}

func parsePorts(list []string) ([]int, error) {
	var out []int
	for _, s := range list {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 65535 {
			return nil, usagef("port %q must be 1-65535", s)
		}
		out = append(out, n)
	}
	return out, nil
}

func joinPorts(ports []int) string {
	out := make([]string, len(ports))
	for i, n := range ports {
		out[i] = strconv.Itoa(n)
	}
	return strings.Join(out, ", ")
}

func connectionCmd(a *App) *cobra.Command {
	c := noun("connection", "Servers airlock runs tools on")

	var listTags []string
	list := &cobra.Command{
		Use:   "list",
		Short: "List connections",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			path := "/connections"
			for i, t := range listTags {
				sep := "&"
				if i == 0 {
					sep = "?"
				}
				path += sep + "tag=" + url.QueryEscape(t)
			}
			var cs []store.Connection
			if err := a.call(cmd.Context(), "GET", path, nil, &cs); err != nil {
				return err
			}
			blocked, err := a.blocked(cmd.Context())
			if err != nil {
				return err
			}
			if a.jsonOut {
				out := make([]connectionView, len(cs))
				for i, c := range cs {
					out[i] = connectionView{Connection: c, Blocked: blocked[c.Name]}
				}
				return a.printJSON(out)
			}
			var rows [][]string
			for _, c := range cs {
				state := "ok"
				if b, ok := blocked[c.Name]; ok {
					state = "blocked " + blockedUntil(*b)
				}
				rows = append(rows, []string{c.Name, fmt.Sprintf("%s@%s:%d", c.User, c.Host, c.Port), orDash(strings.Join(c.Tags, " ")), c.RunnerMode, orDash(c.Arch), state})
			}
			a.table([]string{"NAME", "ADDRESS", "TAGS", "RUNNER", "ARCH", "STATE"}, rows)
			return nil
		},
	}
	list.Flags().StringArrayVar(&listTags, "tag", nil, "only connections with this tag (repeatable; any of them)")
	c.AddCommand(list)

	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "Show a connection",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cn store.Connection
			if err := a.call(cmd.Context(), "GET", client.Path("connections", args[0]), nil, &cn); err != nil {
				return err
			}
			blocked, err := a.blocked(cmd.Context())
			if err != nil {
				return err
			}
			v := connectionView{Connection: cn, Blocked: blocked[cn.Name]}
			return a.show(v, func() { a.showConnection(cn, v.Blocked) })
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "unblock NAME",
		Short: "Allow logins again after the server rejected airlockd's credential",
		Long: `When a server rejects airlockd's SSH login, airlockd blocks the connection so
agents retrying a tool can't pile up failed logins (and trip fail2ban, account
lockouts or alerts). Calls fail fast until the block expires or you clear it
here, after fixing the credential.`,
		Args: nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			err := a.call(cmd.Context(), "DELETE", client.Path("breakers", args[0]), nil, nil)
			var ce *client.Error
			if errors.As(err, &ce) && ce.NotFound() {
				// No block: say so, unless the connection itself is missing.
				if err := a.call(cmd.Context(), "GET", client.Path("connections", args[0]), nil, nil); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "%s is not blocked\n", args[0])
				return nil
			}
			if err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "unblocked %s\n", args[0])
			return nil
		},
	})

	var host, user, cred, mode, fp, desc string
	var port int
	var allowShell bool
	var tags, vars, roots, tports, interps []string
	var se serviceEdits
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Add a server (its host key is fetched and pinned)",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			// What is not given comes from the owner's defaults for new
			// connections (airlock settings), as the API would fill it; the
			// port is needed here already, to read the host key.
			fl := cmd.Flags()
			if !fl.Changed("user") || !fl.Changed("credential") || !fl.Changed("port") {
				var st store.Settings
				if err := a.call(cmd.Context(), "GET", "/settings", nil, &st); err != nil {
					return err
				}
				d := st.NewConnection
				if !fl.Changed("user") {
					user = d.User
				}
				if !fl.Changed("credential") {
					cred = d.Credential
				}
				if !fl.Changed("port") && d.Port != 0 {
					port = d.Port
				}
			}
			if host == "" || user == "" || cred == "" {
				return usagef("--host, --user and --credential are required (set defaults for the last two with airlock settings set)")
			}
			cn := store.Connection{Name: args[0], Description: desc, Tags: tags, Host: host, Port: port, User: user, Credential: cred, RunnerMode: mode, AllowShell: allowShell}
			var err error
			if cn.Vars, err = kv(vars, "--var"); err != nil {
				return err
			}
			if cn.Roots, err = kv(roots, "--root"); err != nil {
				return err
			}
			if cn.Interpreters, err = kv(interps, "--interpreter"); err != nil {
				return err
			}
			if cn.TunnelPorts, err = parsePorts(tports); err != nil {
				return err
			}
			if cn.Services, err = editServices(nil, se); err != nil {
				return err
			}
			if cn.HostKey, err = a.pinHostKey(cmd.Context(), cn.Name, cn.Host, cn.Port, fp); err != nil {
				return err
			}
			if err := a.call(cmd.Context(), "POST", "/connections", cn, &cn); err != nil {
				return err
			}
			return a.show(cn, func() {
				fmt.Fprintf(a.Err, "created connection %s; try: airlock connection test %s\n", cn.Name, cn.Name)
			})
		},
	}
	f := create.Flags()
	f.StringVar(&host, "host", "", "server address")
	f.IntVar(&port, "port", 22, "SSH port (default from airlock settings, else 22)")
	f.StringVar(&user, "user", "", "login user (default from airlock settings)")
	f.StringVar(&cred, "credential", "", "credential to log in with (default from airlock settings)")
	f.StringVar(&mode, "runner-mode", "", "kept, ephemeral or none (none installs nothing and offers no built-ins); default from airlock settings, else kept")
	f.StringVar(&desc, "description", "", "description")
	f.StringArrayVar(&tags, "tag", nil, "tag, such as web or prod (repeatable)")
	f.StringArrayVar(&vars, "var", nil, "variable K=V passed as AIRLOCK_VAR_K (repeatable)")
	f.StringArrayVar(&roots, "root", nil, "built-in file root NAME=/abs/path (repeatable)")
	f.StringArrayVar(&interps, "interpreter", nil, "interpreter override TYPE=/abs/path (repeatable)")
	f.StringArrayVar(&tports, "tunnel-port", nil, "loopback port humans may tunnel to (repeatable)")
	f.StringArrayVar(&se.set, "service", nil, serviceFlagHelp)
	se.flags(f)
	f.StringVar(&fp, "host-key-fingerprint", "", "expected SHA256:… host key fingerprint (skips the prompt)")
	f.BoolVar(&allowShell, "allow-shell", false, "allow shells and commands (the owner's, and agent tokens with --shell); every session is recorded")
	c.AddCommand(create)

	c.AddCommand(connectionUpdateCmd(a))

	edit := &cobra.Command{
		Use:   "edit NAME",
		Short: "Edit a connection's JSON in $EDITOR (terminal only)",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !a.interactive() {
				return usagef("editing needs a terminal; use airlock connection update")
			}
			var cn store.Connection
			if err := a.call(cmd.Context(), "GET", client.Path("connections", args[0]), nil, &cn); err != nil {
				return err
			}
			dir, err := os.MkdirTemp("", "airlock-edit-")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(dir) }()
			path := filepath.Join(dir, args[0]+".json")
			doc, _ := json.MarshalIndent(editableConnection(cn), "", "  ")
			for {
				if err := os.WriteFile(path, append(doc, '\n'), 0o600); err != nil { // #nosec G703 -- private temp dir; name is a validated connection name
					return err
				}
				if err := toolkit.Edit(cmd.Context(), a.RT, path); err != nil {
					return err
				}
				if doc, err = os.ReadFile(path); err != nil { // #nosec G304 -- our temp file
					return err
				}
				if len(bytes.TrimSpace(doc)) == 0 {
					return &ExitErr{Code: ExitError, Err: errCancelled}
				}
				var in store.Connection
				dec := json.NewDecoder(bytes.NewReader(doc))
				dec.DisallowUnknownFields()
				perr := dec.Decode(&in)
				if perr == nil && in.Name != args[0] {
					perr = fmt.Errorf("the name must stay %q", args[0])
				}
				if perr == nil && (in.Host != cn.Host || in.Port != cn.Port) && in.HostKey == cn.HostKey {
					in.HostKey, perr = a.pinHostKey(cmd.Context(), in.Name, in.Host, in.Port, "")
				}
				if perr == nil {
					perr = a.call(cmd.Context(), "PUT", client.Path("connections", args[0]), in, &cn)
				}
				if perr == nil {
					return a.show(cn, func() { fmt.Fprintf(a.Err, "updated connection %s\n", cn.Name) })
				}
				fmt.Fprintln(a.Err, perr)
				again, cerr := a.confirm("Edit again?", "")
				if cerr != nil || !again {
					return &ExitErr{Code: ExitError, Err: perr}
				}
			}
		},
	}
	c.AddCommand(edit)

	var impFile string
	var impReplace bool
	imp := &cobra.Command{
		Use:   "import",
		Short: "Create or replace many connections from a JSON list (all or nothing)",
		Long: `Create many connections at once from a JSON list in the format written by
"airlock connection export". An item without host_key gets the server's key
fetched: it is pinned if it matches the item's host_key_fingerprint, or after
you confirm it on a terminal.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if impFile == "" {
				return usagef("--file FILE is required")
			}
			data, err := readFile(impFile)
			if err != nil {
				return err
			}
			var items []wire.ConnectionFileItem
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&items); err != nil {
				return &ExitErr{Code: ExitError, Err: fmt.Errorf("%s: %w", impFile, err)}
			}
			if len(items) == 0 {
				return usagef("%s lists no connections", impFile)
			}
			req := wire.ConnectionImport{Replace: impReplace}
			for _, it := range items {
				cn := it.Connection
				if !resourceNameRe.MatchString(cn.Name) {
					return usagef("%s: connection name %q must match %s", impFile, cn.Name, resourceNameRe)
				}
				if cn.Port == 0 {
					cn.Port = 22
				}
				if cn.HostKey == "" {
					if cn.HostKey, err = a.pinHostKey(cmd.Context(), cn.Name, cn.Host, cn.Port, it.HostKeyFingerprint); err != nil {
						return err
					}
				} else if it.HostKeyFingerprint != "" {
					return usagef("%s: give host_key or host_key_fingerprint, not both", cn.Name)
				}
				req.Items = append(req.Items, wire.ConnectionFileItem{Connection: cn})
			}
			var sum wire.ImportSummary
			if err := a.call(cmd.Context(), "POST", "/connections/import", req, &sum); err != nil {
				return err
			}
			return a.show(sum, func() { a.showImport(sum) })
		},
	}
	imp.Flags().StringVar(&impFile, "file", "", "JSON list of connections")
	imp.Flags().BoolVar(&impReplace, "replace", false, "replace connections that already exist")
	c.AddCommand(imp)

	var expFile string
	exp := &cobra.Command{
		Use:   "export",
		Short: "Write all connections to a JSON file (credential names only, no secrets)",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if expFile == "" {
				return usagef("--file FILE is required")
			}
			var cs []store.Connection
			if err := a.call(cmd.Context(), "GET", "/connections", nil, &cs); err != nil {
				return err
			}
			out := make([]map[string]any, len(cs))
			for i, cn := range cs {
				out[i] = editableConnection(cn)
			}
			b, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			fh, err := os.OpenFile(expFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- user-named file
			if err != nil {
				return err
			}
			if _, err := fh.Write(append(b, '\n')); err != nil {
				_ = fh.Close()
				return err
			}
			if err := fh.Close(); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "exported %d connections to %s\n", len(cs), expFile)
			return nil
		},
	}
	exp.Flags().StringVar(&expFile, "file", "", "file to create")
	c.AddCommand(exp)

	var rkFP string
	rekey := &cobra.Command{
		Use:   "rekey-host NAME",
		Short: "Re-pin a server's host key after it changed",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var cn store.Connection
			if err := a.call(cmd.Context(), "GET", client.Path("connections", args[0]), nil, &cn); err != nil {
				return err
			}
			key, err := a.pinHostKey(cmd.Context(), cn.Name, cn.Host, cn.Port, rkFP)
			if err != nil {
				return err
			}
			if key == cn.HostKey {
				fmt.Fprintf(a.Err, "%s: host key unchanged\n", cn.Name)
				return nil
			}
			cn.HostKey = key
			if err := a.call(cmd.Context(), "PUT", client.Path("connections", args[0]), cn, &cn); err != nil {
				return err
			}
			return a.show(cn, func() { fmt.Fprintf(a.Err, "pinned the new host key for %s\n", cn.Name) })
		},
	}
	rekey.Flags().StringVar(&rkFP, "host-key-fingerprint", "", "expected SHA256:… fingerprint (skips the prompt)")
	c.AddCommand(rekey)

	c.AddCommand(&cobra.Command{
		Use:   "test NAME",
		Short: "Log in, detect the architecture and check the runner",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var rep wire.TestReport
			if err := a.call(cmd.Context(), "POST", client.Path("connections", args[0], "test"), nil, &rep); err != nil {
				return err
			}
			return a.show(rep, func() {
				fmt.Fprintf(a.Out, "connection: %s\n", rep.Connection)
				fmt.Fprintf(a.Out, "arch:       %s\n", rep.Arch)
				if rep.RunnerMode == store.RunnerNone {
					fmt.Fprintf(a.Out, "runner:     none (nothing installed; scripts run through the server's shell)\n")
				} else {
					fmt.Fprintf(a.Out, "runner:     %s (%s)\n", rep.RunnerStatus, rep.RunnerMode)
				}
				if rep.RunnerSHA256 != "" {
					fmt.Fprintf(a.Out, "sha256:     %s\n", rep.RunnerSHA256)
				}
				if rep.Probe != nil {
					pj, _ := json.Marshal(rep.Probe)
					fmt.Fprintf(a.Out, "probe:      %s\n", pj)
				}
				fmt.Fprintf(a.Out, "took:       %dms\n", rep.DurationMS)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "uninstall NAME",
		Short: "Remove ~/.airlock from the server (kept runner mode)",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "POST", client.Path("connections", args[0], "uninstall"), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "removed the runner from %s\n", args[0])
			return nil
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a connection (the server is not touched)",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("connections", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted connection %s\n", args[0])
			return nil
		},
	})
	return c
}

func connectionUpdateCmd(a *App) *cobra.Command {
	var host, user, cred, mode, desc string
	var port int
	var allowShell bool
	var addTag, rmTag, setV, unsetV, setR, unsetR, setI, unsetI, addTP, rmTP []string
	var se serviceEdits
	cmd := &cobra.Command{
		Use:   "update NAME",
		Short: "Change a connection",
		Args:  nameArg(resourceNameRe, "connection"),
		RunE: func(cmd *cobra.Command, args []string) error {
			fl := cmd.Flags()
			if !localChanged(cmd) {
				return usagef("nothing to change")
			}
			var cn store.Connection
			if err := a.call(cmd.Context(), "GET", client.Path("connections", args[0]), nil, &cn); err != nil {
				return err
			}
			oldHost, oldPort := cn.Host, cn.Port
			if fl.Changed("host") {
				cn.Host = host
			}
			if fl.Changed("port") {
				cn.Port = port
			}
			if fl.Changed("user") {
				cn.User = user
			}
			if fl.Changed("credential") {
				cn.Credential = cred
			}
			if fl.Changed("runner-mode") {
				cn.RunnerMode = mode
			}
			if fl.Changed("description") {
				cn.Description = desc
			}
			if fl.Changed("allow-shell") {
				cn.AllowShell = allowShell
			}
			var err error
			if cn.Tags, err = editList(cn.Tags, addTag, rmTag, "tag"); err != nil {
				return err
			}
			if cn.Vars, err = editMap(cn.Vars, setV, unsetV, "var"); err != nil {
				return err
			}
			if cn.Roots, err = editMap(cn.Roots, setR, unsetR, "root"); err != nil {
				return err
			}
			if cn.Interpreters, err = editMap(cn.Interpreters, setI, unsetI, "interpreter"); err != nil {
				return err
			}
			add, err := parsePorts(addTP)
			if err != nil {
				return err
			}
			rm, err := parsePorts(rmTP)
			if err != nil {
				return err
			}
			if cn.TunnelPorts, err = editList(cn.TunnelPorts, add, rm, "tunnel port"); err != nil {
				return err
			}
			slices.Sort(cn.TunnelPorts)
			if cn.Services, err = editServices(cn.Services, se); err != nil {
				return err
			}
			if cn.Host != oldHost || cn.Port != oldPort {
				if cn.HostKey, err = a.pinHostKey(cmd.Context(), cn.Name, cn.Host, cn.Port, ""); err != nil {
					return err
				}
			}
			if err := a.call(cmd.Context(), "PUT", client.Path("connections", args[0]), cn, &cn); err != nil {
				return err
			}
			return a.show(cn, func() { a.showConnection(cn, nil) })
		},
	}
	f := cmd.Flags()
	f.StringVar(&host, "host", "", "new server address (re-pins the host key)")
	f.IntVar(&port, "port", 22, "new SSH port (re-pins the host key)")
	f.StringVar(&user, "user", "", "new login user")
	f.StringVar(&cred, "credential", "", "new credential")
	f.StringVar(&mode, "runner-mode", "", "kept, ephemeral or none (none installs nothing and offers no built-ins)")
	f.StringVar(&desc, "description", "", "new description")
	f.StringArrayVar(&addTag, "add-tag", nil, "tag to add (repeatable)")
	f.StringArrayVar(&rmTag, "remove-tag", nil, "tag to remove (repeatable)")
	f.StringArrayVar(&setV, "set-var", nil, "variable K=V (repeatable)")
	f.StringArrayVar(&unsetV, "unset-var", nil, "variable to remove (repeatable)")
	f.StringArrayVar(&setR, "set-root", nil, "built-in root NAME=/abs/path (repeatable)")
	f.StringArrayVar(&unsetR, "unset-root", nil, "root to remove (repeatable)")
	f.StringArrayVar(&setI, "set-interpreter", nil, "interpreter override TYPE=/abs/path (repeatable)")
	f.StringArrayVar(&unsetI, "unset-interpreter", nil, "interpreter override to remove (repeatable)")
	f.StringArrayVar(&addTP, "add-tunnel-port", nil, "tunnel port to allow (repeatable)")
	f.StringArrayVar(&rmTP, "remove-tunnel-port", nil, "tunnel port to remove (repeatable)")
	f.StringArrayVar(&se.set, "set-service", nil, serviceFlagHelp)
	f.StringArrayVar(&se.unset, "unset-service", nil, "service to remove (repeatable)")
	se.flags(f)
	f.BoolVar(&allowShell, "allow-shell", false, "allow shells and commands (--allow-shell=false turns them off)")
	return cmd
}

// editableConnection is a connection without the fields the server
// manages (arch and timestamps), for editing and export.
func editableConnection(c store.Connection) map[string]any {
	b, _ := json.Marshal(c)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m, "arch")
	delete(m, "created")
	delete(m, "updated")
	delete(m, "secrets")
	return m
}

// connectionView is a connection with its block state, for --json.
type connectionView struct {
	store.Connection
	Blocked *store.Breaker `json:"blocked,omitempty"`
}

// blocked returns the currently blocked connections by name.
func (a *App) blocked(ctx context.Context) (map[string]*store.Breaker, error) {
	var bs []store.Breaker
	if err := a.call(ctx, "GET", "/breakers", nil, &bs); err != nil {
		return nil, err
	}
	out := make(map[string]*store.Breaker, len(bs))
	for i := range bs {
		out[bs[i].Connection] = &bs[i]
	}
	return out, nil
}

func blockedUntil(b store.Breaker) string {
	if b.Until.IsZero() {
		return "until unblocked"
	}
	return "until " + b.Until.Local().Format("2006-01-02 15:04")
}

func blockedText(b store.Breaker) string {
	return b.Reason + ", " + blockedUntil(b) + "; airlock connection unblock " + b.Connection
}

func (a *App) showConnection(c store.Connection, b *store.Breaker) {
	p := func(k, v string) { fmt.Fprintf(a.Out, "%-13s %s\n", k+":", v) }
	p("name", c.Name)
	if c.Description != "" {
		p("description", c.Description)
	}
	p("address", fmt.Sprintf("%s@%s:%d", c.User, c.Host, c.Port))
	p("credential", c.Credential)
	p("tags", orDash(strings.Join(c.Tags, " ")))
	p("runner mode", c.RunnerMode)
	p("arch", orDash(c.Arch))
	p("vars", orDash(joinKV(c.Vars)))
	var names []string
	for _, s := range secretList(c) {
		names = append(names, s.Name+" (set "+s.Set.Local().Format("2006-01-02")+")")
	}
	p("secrets", orDash(strings.Join(names, " ")))
	p("roots", orDash(joinKV(c.Roots)))
	p("interpreters", orDash(joinKV(c.Interpreters)))
	p("tunnel ports", orDash(joinPorts(c.TunnelPorts)))
	if lines := serviceLines(c.Services); len(lines) > 0 {
		p("services", strings.Join(lines, "\n"+strings.Repeat(" ", 14)))
	} else {
		p("services", "-")
	}
	p("shell", map[bool]string{true: "allowed (recorded)", false: "-"}[c.AllowShell])
	p("host key", orDash(c.HostKey))
	if b != nil {
		p("blocked", blockedText(*b))
	}
}
