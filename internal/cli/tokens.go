package cli

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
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
	d, err := parseTTL(s)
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
	c := noun("token", "Agent tokens: what each AI client may see and call on /mcp")

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List tokens",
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
		Short: "Show a token's scope (never its secret)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var t store.Token
			if err := a.call(cmd.Context(), "GET", client.Path("tokens", args[0]), nil, &t); err != nil {
				return err
			}
			return a.show(t, func() { a.showToken(t) })
		},
	})

	var conns, labels, tools, cidrs []string
	var allTools bool
	var rate, expires string
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create an agent token (the secret is printed once)",
		Args:  nameArg(resourceNameRe, "token"),
		RunE: func(cmd *cobra.Command, args []string) error {
			t := store.Token{Name: args[0], Kind: store.TokenAgent, Connections: conns, Tools: tools, AllTools: allTools, CIDRs: cidrs}
			var err error
			if t.Labels, err = kv(labels, "--label"); err != nil {
				return err
			}
			if err := checkCIDRs(cidrs); err != nil {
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
			if allTools && len(tools) > 0 {
				return usagef("--all-tools and --tool are exclusive")
			}
			var out api.TokenCreated
			if err := a.call(cmd.Context(), "POST", "/tokens", t, &out); err != nil {
				return err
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
	f.StringArrayVar(&conns, "connection", nil, "connection the token may use (repeatable)")
	f.StringArrayVar(&labels, "label", nil, "also allow connections with this label K=V (repeatable; all must match)")
	f.StringArrayVar(&tools, "tool", nil, "tool the token may call (repeatable)")
	f.BoolVar(&allTools, "all-tools", false, "allow every tool on the allowed connections")
	f.StringArrayVar(&cidrs, "cidr", nil, "client address range allowed to use the token (repeatable)")
	f.StringVar(&rate, "rate", "", "rate limit, e.g. 60/min")
	f.StringVar(&expires, "expires", "", "lifetime, e.g. 30d (default never)")
	c.AddCommand(create)

	var addC, rmC, setL, unsetL, addT, rmT, addCIDR, rmCIDR []string
	var uAll, uRate, uExpires string
	update := &cobra.Command{
		Use:   "update NAME",
		Short: "Change a token's scope",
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
			if t.Connections, err = editList(t.Connections, addC, rmC, "connection"); err != nil {
				return err
			}
			if t.Labels, err = editMap(t.Labels, setL, unsetL, "label"); err != nil {
				return err
			}
			if t.Tools, err = editList(t.Tools, addT, rmT, "tool"); err != nil {
				return err
			}
			if err := checkCIDRs(addCIDR); err != nil {
				return err
			}
			if t.CIDRs, err = editList(t.CIDRs, addCIDR, rmCIDR, "cidr"); err != nil {
				return err
			}
			if cmd.Flags().Changed("all-tools") {
				if t.AllTools, err = strconv.ParseBool(uAll); err != nil {
					return usagef("--all-tools must be true or false")
				}
			}
			if t.AllTools && len(t.Tools) > 0 {
				return usagef("a token cannot have both all tools and a tool list; remove the tools or pass --all-tools=false")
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
			if err := a.call(cmd.Context(), "PUT", client.Path("tokens", args[0]), t, &t); err != nil {
				return err
			}
			return a.show(t, func() { a.showToken(t) })
		},
	}
	uf := update.Flags()
	uf.StringArrayVar(&addC, "add-connection", nil, "connection to allow (repeatable)")
	uf.StringArrayVar(&rmC, "remove-connection", nil, "connection to disallow (repeatable)")
	uf.StringArrayVar(&setL, "set-label", nil, "label selector K=V to set (repeatable)")
	uf.StringArrayVar(&unsetL, "unset-label", nil, "label selector key to remove (repeatable)")
	uf.StringArrayVar(&addT, "add-tool", nil, "tool to allow (repeatable)")
	uf.StringArrayVar(&rmT, "remove-tool", nil, "tool to disallow (repeatable)")
	uf.StringArrayVar(&addCIDR, "add-cidr", nil, "client range to allow (repeatable)")
	uf.StringArrayVar(&rmCIDR, "remove-cidr", nil, "client range to remove (repeatable)")
	uf.StringVar(&uAll, "all-tools", "", "true or false")
	uf.StringVar(&uRate, "rate", "", "new rate limit, e.g. 60/min, or none")
	uf.StringVar(&uExpires, "expires", "", "new lifetime from now, e.g. 30d, or never")
	c.AddCommand(update)

	c.AddCommand(&cobra.Command{
		Use:   "revoke NAME",
		Short: "Revoke a token immediately",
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

func scopeConns(t store.Token) string {
	parts := append([]string{}, t.Connections...)
	if len(t.Labels) > 0 {
		parts = append(parts, "labels("+joinKV(t.Labels)+")")
	}
	if t.Kind == store.TokenOwner {
		return "(owner)"
	}
	return orDash(strings.Join(parts, ","))
}

func scopeTools(t store.Token) string {
	switch {
	case t.Kind == store.TokenOwner:
		return "(owner)"
	case t.AllTools:
		return "all"
	}
	return orDash(strings.Join(t.Tools, ","))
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
	rate := "-"
	if t.RatePerMinute > 0 {
		rate = strconv.Itoa(t.RatePerMinute) + "/min"
	}
	fmt.Fprintf(a.Out, "rate:        %s\n", rate)
	fmt.Fprintf(a.Out, "expires:     %s\n", expiresText(t.Expires))
}

// parseTTL reads a Go duration or a whole number of days like "30d".
func parseTTL(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}
