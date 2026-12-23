package cli

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// parseRate reads "60/min", "60/m", "2/s" or a bare per-minute number.
func parseRate(s string) (int, error) {
	n, unit, _ := strings.Cut(s, "/")
	v, err := strconv.Atoi(strings.TrimSpace(n))
	if err != nil || v < 0 {
		return 0, usagef("--rate %q must look like 60/min", s)
	}
	switch strings.TrimSpace(unit) {
	case "", "m", "min", "minute":
		return v, nil
	case "s", "sec", "second":
		return v * 60, nil
	case "h", "hour":
		if v%60 != 0 {
			return 0, usagef("--rate %q: hourly rates must be a multiple of 60", s)
		}
		return v / 60, nil
	}
	return 0, usagef("--rate %q: unit must be s, min or h", s)
}

func parseExpires(s string) (time.Time, error) {
	if s == "" || s == "never" {
		return time.Time{}, nil
	}
	d, err := spec.ParseDuration(s)
	if err != nil || d <= 0 {
		return time.Time{}, usagef("--expires %q must be a duration like 12h or 30d, or never", s)
	}
	return time.Now().Add(d).UTC().Truncate(time.Second), nil
}

func checkCIDRs(cs []string) error {
	for _, c := range cs {
		if _, err := netip.ParsePrefix(c); err != nil {
			return usagef("--cidr %q is not a CIDR like 10.0.0.0/24", c)
		}
	}
	return nil
}

func tokenCmd(a *App) *cobra.Command {
	c := noun("token", "Agent tokens: what each AI client may see and call")
	c.Long = "An agent token is what an AI client presents to the gateway; its scope decides what the client may see and call.\n\n" +
		"On the gateway, as the owner: create, list, show, update, grant (databases), ungrant, revoke.\n" +
		"On this machine, where an agent runs: save keeps a token's secret under its name, saved lists what is kept " +
		"here, forget deletes one. airlock use NAME then points a project at a saved token."
	c.AddCommand(savedCmds(a)...)

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "On the gateway: list tokens",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ts []store.Token
			if err := a.call(cmd.Context(), "GET", "/tokens", nil, &ts); err != nil {
				return err
			}
			return a.show(ts, func() {
				var rows [][]string
				for _, t := range ts {
					rows = append(rows, []string{t.Name, t.Kind, t.Hint, scopeConns(t), scopeTools(t), expiresText(t.Expires)})
				}
				a.table([]string{"NAME", "KIND", "PREFIX", "CONNECTIONS", "TOOLS", "EXPIRES"}, rows)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "On the gateway: show a token's scope (never its secret)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var t store.Token
			if err := a.call(cmd.Context(), "GET", client.Path("tokens", args[0]), nil, &t); err != nil {
				return err
			}
			var tools []store.ToolInfo
			var toolsErr error
			if t.Kind == store.TokenAgent {
				toolsErr = a.call(cmd.Context(), "GET", client.Path("tokens", args[0])+"/tools", nil, &tools)
			}
			if a.jsonOut {
				return a.show(struct {
					store.Token
					Resolved []store.ToolInfo `json:"resolved_tools,omitempty"`
				}{t, tools}, nil)
			}
			a.showToken(t)
			if toolsErr != nil {
				fmt.Fprintf(a.Err, "could not list the tools it resolves to: %v\n", toolsErr)
			} else if t.Kind == store.TokenAgent {
				fmt.Fprintln(a.Out, "\nresolves to:")
				var rows [][]string
				for _, ti := range tools {
					rows = append(rows, []string{ti.Name, ti.Reason, strings.Join(ti.Targets, ",")})
				}
				if len(rows) == 0 {
					fmt.Fprintln(a.Out, "  (no tools)")
				} else {
					a.table([]string{"TOOL", "WHY", "TARGETS"}, rows)
				}
			}
			return nil
		},
	})

	var conns, tags, denyConns, denyTags, tools, toolTags, denyTools, denyToolTags, cidrs, tports, svcs []string
	var allConns, allTools, shell, save bool
	var rate, expires string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "On the gateway: create an agent token (the secret is printed once, or kept with --save)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			t := store.Token{Name: args[0], Kind: store.TokenAgent,
				Connections: store.Scope{All: allConns, Names: conns, Tags: tags, DenyNames: denyConns, DenyTags: denyTags},
				Tools:       store.Scope{All: allTools, Names: tools, Tags: toolTags, DenyNames: denyTools, DenyTags: denyToolTags},
				CIDRs:       cidrs, Shell: shell, Services: svcs}
			var err error
			if err := checkCIDRs(cidrs); err != nil {
				return err
			}
			if t.TunnelPorts, err = parsePorts(tports); err != nil {
				return err
			}
			if rate != "" {
				if t.RatePerMinute, err = parseRate(rate); err != nil {
					return err
				}
			}
			if t.Expires, err = parseExpires(expires); err != nil {
				return err
			}
			var out wire.TokenCreated
			if err := a.call(cmd.Context(), "POST", "/tokens", t, &out); err != nil {
				return err
			}
			if save {
				// The secret goes into the saved file and is not printed.
				var sess Session
				_ = a.readJSON("session.json", &sess)
				server, err := checkServer(a.serverURL(&sess))
				if err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "created token %s\n", out.Token.Name)
				if err := a.saveToken(out.Token.Name, SavedToken{Server: server, Token: out.Secret}); err != nil {
					return fmt.Errorf("the token was created but not saved: %w; revoke it and create it again", err)
				}
				return a.show(out.Token, func() {})
			}
			if a.jsonOut {
				return a.printJSON(out)
			}
			fmt.Fprintf(a.Err, "created token %s; this is the only time the secret is shown:\n", out.Token.Name)
			fmt.Fprintln(a.Out, out.Secret)
			return nil
		},
	}
	f := create.Flags()
	f.BoolVar(&allConns, "all-connections", false, "reach every connection, including ones added later")
	f.StringArrayVar(&conns, "connection", nil, "connection the token reaches (repeatable)")
	f.StringArrayVar(&tags, "tag", nil, "also reach connections with this tag (repeatable; any of them)")
	f.StringArrayVar(&denyConns, "deny-connection", nil, "never reach this connection; deny wins (repeatable)")
	f.StringArrayVar(&denyTags, "deny-tag", nil, "never reach connections with this tag; deny wins (repeatable)")
	f.BoolVar(&allTools, "all-tools", false, "allow every tool, including ones added later")
	f.StringArrayVar(&tools, "tool", nil, "tool the token may call (repeatable)")
	f.StringArrayVar(&toolTags, "tool-tag", nil, "also allow tools with this tag (repeatable; any of them; automatic tags work too: script, builtin, writes, python...)")
	f.StringArrayVar(&denyTools, "deny-tool", nil, "never allow this tool; deny wins (repeatable)")
	f.StringArrayVar(&denyToolTags, "deny-tool-tag", nil, "never allow tools with this tag, e.g. writes for read-only; deny wins (repeatable)")
	f.StringArrayVar(&cidrs, "cidr", nil, "client address range allowed to use the token (repeatable)")
	f.StringArrayVar(&tports, "tunnel-port", nil, "loopback port the token may tunnel to, on its connections that list it too (repeatable)")
	f.StringArrayVar(&svcs, "service", nil, "connection service the token may open, by name, on its connections that have it (repeatable)")
	f.StringVar(&rate, "rate", "", "rate limit, e.g. 60/min")
	f.StringVar(&expires, "expires", "", "lifetime, e.g. 30d (default never)")
	f.BoolVar(&shell, "shell", false, "allow shells and run_command on its connections that allow shells (recorded)")
	f.BoolVar(&save, "save", false, "keep the secret on this machine under the token's name instead of printing it (as airlock token save)")
	c.AddCommand(create)

	// Each list the token holds, with its --add-X and --remove-X flags.
	lists := []struct {
		flag, what string
		get        func(*store.Token) *[]string
		add, rm    []string
	}{
		{flag: "connection", what: "connection", get: func(t *store.Token) *[]string { return &t.Connections.Names }},
		{flag: "tag", what: "tag", get: func(t *store.Token) *[]string { return &t.Connections.Tags }},
		{flag: "deny-connection", what: "denied connection", get: func(t *store.Token) *[]string { return &t.Connections.DenyNames }},
		{flag: "deny-tag", what: "denied tag", get: func(t *store.Token) *[]string { return &t.Connections.DenyTags }},
		{flag: "tool", what: "tool", get: func(t *store.Token) *[]string { return &t.Tools.Names }},
		{flag: "tool-tag", what: "tool tag", get: func(t *store.Token) *[]string { return &t.Tools.Tags }},
		{flag: "deny-tool", what: "denied tool", get: func(t *store.Token) *[]string { return &t.Tools.DenyNames }},
		{flag: "deny-tool-tag", what: "denied tool tag", get: func(t *store.Token) *[]string { return &t.Tools.DenyTags }},
	}
	var addCIDR, rmCIDR, addTP, rmTP, addS, rmS []string
	var uAllConns, uAll, uRate, uExpires string
	var uShell bool
	update := &cobra.Command{
		Use:   "update NAME",
		Short: "On the gateway: change a token's scope",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !localChanged(cmd) {
				return usagef("nothing to change")
			}
			var t store.Token
			if err := a.call(cmd.Context(), "GET", client.Path("tokens", args[0]), nil, &t); err != nil {
				return err
			}
			var err error
			for _, l := range lists {
				if *l.get(&t), err = editList(*l.get(&t), l.add, l.rm, l.what); err != nil {
					return err
				}
			}
			if err := checkCIDRs(addCIDR); err != nil {
				return err
			}
			if t.CIDRs, err = editList(t.CIDRs, addCIDR, rmCIDR, "cidr"); err != nil {
				return err
			}
			addPorts, err := parsePorts(addTP)
			if err != nil {
				return err
			}
			rmPorts, err := parsePorts(rmTP)
			if err != nil {
				return err
			}
			if t.TunnelPorts, err = editList(t.TunnelPorts, addPorts, rmPorts, "tunnel port"); err != nil {
				return err
			}
			slices.Sort(t.TunnelPorts)
			if t.Services, err = editList(t.Services, addS, rmS, "service"); err != nil {
				return err
			}
			if cmd.Flags().Changed("all-connections") {
				if t.Connections.All, err = strconv.ParseBool(uAllConns); err != nil {
					return usagef("--all-connections must be true or false")
				}
			}
			if cmd.Flags().Changed("all-tools") {
				if t.Tools.All, err = strconv.ParseBool(uAll); err != nil {
					return usagef("--all-tools must be true or false")
				}
			}
			if cmd.Flags().Changed("rate") {
				t.RatePerMinute = 0
				if uRate != "" && uRate != "none" {
					if t.RatePerMinute, err = parseRate(uRate); err != nil {
						return err
					}
				}
			}
			if cmd.Flags().Changed("expires") {
				if t.Expires, err = parseExpires(uExpires); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("shell") {
				t.Shell = uShell
			}
			if err := a.call(cmd.Context(), "PUT", client.Path("tokens", args[0]), t, &t); err != nil {
				return err
			}
			return a.show(t, func() { a.showToken(t) })
		},
	}
	uf := update.Flags()
	for i := range lists {
		l := &lists[i]
		uf.StringArrayVar(&l.add, "add-"+l.flag, nil, "add a "+l.what+" (repeatable)")
		uf.StringArrayVar(&l.rm, "remove-"+l.flag, nil, "remove a "+l.what+" (repeatable)")
	}
	uf.StringVar(&uAllConns, "all-connections", "", "true or false")
	uf.StringArrayVar(&addCIDR, "add-cidr", nil, "client range to allow (repeatable)")
	uf.StringArrayVar(&rmCIDR, "remove-cidr", nil, "client range to remove (repeatable)")
	uf.StringArrayVar(&addTP, "add-tunnel-port", nil, "tunnel port to allow (repeatable)")
	uf.StringArrayVar(&rmTP, "remove-tunnel-port", nil, "tunnel port to remove (repeatable)")
	uf.StringArrayVar(&addS, "add-service", nil, "service to allow, by name (repeatable)")
	uf.StringArrayVar(&rmS, "remove-service", nil, "service to remove (repeatable)")
	uf.StringVar(&uAll, "all-tools", "", "true or false")
	uf.StringVar(&uRate, "rate", "", "new rate limit, e.g. 60/min, or none")
	uf.StringVar(&uExpires, "expires", "", "new lifetime from now, e.g. 30d, or never")
	uf.BoolVar(&uShell, "shell", false, "allow shells and run_command (--shell=false turns them off)")
	c.AddCommand(update)

	c.AddCommand(tokenGrantCmd(a), tokenUngrantCmd(a))
	c.AddCommand(&cobra.Command{
		Use:   "revoke NAME",
		Short: "On the gateway: revoke a token immediately",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("tokens", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "revoked token %s\n", args[0])
			return nil
		},
	})
	return c
}

// scope says what a token allows and denies, e.g. "web-1, tag:dev except tag:prod".
func scope(sc store.Scope) string {
	var allow, deny []string
	if sc.All {
		allow = append(allow, "all")
	}
	allow = append(allow, sc.Names...)
	for _, t := range sc.Tags {
		allow = append(allow, "tag:"+t)
	}
	deny = append(deny, sc.DenyNames...)
	for _, t := range sc.DenyTags {
		deny = append(deny, "tag:"+t)
	}
	out := orDash(strings.Join(allow, ", "))
	if len(deny) > 0 {
		out += " except " + strings.Join(deny, ", ")
	}
	return out
}

func scopeConns(t store.Token) string {
	if t.Kind != store.TokenAgent {
		return "(" + t.Kind + ")"
	}
	return scope(t.Connections)
}

func scopeTools(t store.Token) string {
	if t.Kind != store.TokenAgent {
		return "(" + t.Kind + ")"
	}
	return scope(t.Tools)
}

func expiresText(t time.Time) string {
	if t.IsZero() {
		return "never"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func (a *App) showToken(t store.Token) {
	fmt.Fprintf(a.Out, "name:        %s\n", t.Name)
	fmt.Fprintf(a.Out, "kind:        %s\n", t.Kind)
	fmt.Fprintf(a.Out, "prefix:      %s\n", t.Hint)
	fmt.Fprintf(a.Out, "connections: %s\n", scopeConns(t))
	fmt.Fprintf(a.Out, "tools:       %s\n", scopeTools(t))
	fmt.Fprintf(a.Out, "cidrs:       %s\n", orDash(strings.Join(t.CIDRs, ", ")))
	if t.Kind == store.TokenAgent {
		fmt.Fprintf(a.Out, "services:    %s\n", orDash(strings.Join(t.Services, ", ")))
		fmt.Fprintf(a.Out, "tunnels:     %s\n", orDash(joinPorts(t.TunnelPorts)))
		fmt.Fprintf(a.Out, "shell:       %s\n", map[bool]string{true: "allowed on connections that allow shells (recorded)", false: "-"}[t.Shell])
		for i, g := range t.Databases {
			fmt.Fprintf(a.Out, "database %d:  %s\n", i+1, grantText(g))
		}
	}
	rate := "-"
	if t.RatePerMinute > 0 {
		rate = strconv.Itoa(t.RatePerMinute) + "/min"
	}
	fmt.Fprintf(a.Out, "rate:        %s\n", rate)
	fmt.Fprintf(a.Out, "expires:     %s\n", expiresText(t.Expires))
}
