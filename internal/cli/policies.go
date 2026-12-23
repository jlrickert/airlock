package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
)

// serverScopeFlags choose database servers. They are not --server, which
// is airlockd's own address everywhere.
func serverScopeFlags(f *pflag.FlagSet, sc *store.Scope) {
	f.StringArrayVar(&sc.Names, "dbserver", nil, "database server, by its name in airlock (repeatable)")
	f.StringArrayVar(&sc.Tags, "dbserver-tag", nil, "also database servers with this tag (repeatable; any of them)")
	f.BoolVar(&sc.All, "all-dbservers", false, "every database server, including ones added later")
	f.StringArrayVar(&sc.DenyNames, "deny-dbserver", nil, "not this database server; deny wins (repeatable)")
	f.StringArrayVar(&sc.DenyTags, "deny-dbserver-tag", nil, "not database servers with this tag; deny wins (repeatable)")
}

const databasePatternHelp = "a name (shop), a glob (shop_*) or a regular expression between slashes (/^shop_/)"

// onDatabases says which databases a grant or a policy is about.
func onDatabases(sc store.Scope, databases []string) string {
	if len(databases) == 0 {
		return "every database on " + scope(sc)
	}
	return strings.Join(databases, ", ") + " on " + scope(sc)
}

// policyText says what a policy keeps from agents: "tables users, pay_* of
// every database on tag:prod".
func policyText(p store.DatabasePolicy) string {
	on := onDatabases(p.Servers, p.Databases)
	if p.Closes() {
		return "agents may not use " + on
	}
	var no []string
	if len(p.DenyActions) > 0 {
		no = append(no, "agents may not "+strings.Join(p.DenyActions, ", "))
	}
	if len(p.DenyTables) > 0 {
		no = append(no, "agents may not take tables "+strings.Join(p.DenyTables, ", "))
	}
	return strings.Join(no, "; ") + ": " + on
}

func policyCmd(a *App) *cobra.Command {
	c := noun("policy", "Rules on databases that every agent is held to")
	c.Long = "A policy says what no agent may do with databases, or which tables none may take anything of, whatever its token says. " +
		"It only takes away: tokens are given databases with airlock token grant. You are not held to policies.\n\n" +
		"With neither --deny-table nor --deny-action a policy closes its databases to agents."

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List policies",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ps []store.DatabasePolicy
			if err := a.call(cmd.Context(), "GET", "/dbpolicies", nil, &ps); err != nil {
				return err
			}
			return a.show(ps, func() {
				var rows [][]string
				for _, p := range ps {
					actions := orDash(strings.Join(p.DenyActions, " "))
					if p.Closes() {
						actions = "all"
					}
					rows = append(rows, []string{p.Name, scope(p.Servers), orDefault(strings.Join(p.Databases, " "), "all"),
						orDash(strings.Join(p.DenyTables, " ")), actions})
				}
				a.table([]string{"NAME", "SERVERS", "DATABASES", "DENIED TABLES", "DENIED ACTIONS"}, rows)
			})
		},
	}, &cobra.Command{
		Use:   "show NAME",
		Short: "Show a policy",
		Args:  nameArg(resourceNameRe, "policy"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var p store.DatabasePolicy
			if err := a.call(cmd.Context(), "GET", client.Path("dbpolicies", args[0]), nil, &p); err != nil {
				return err
			}
			return a.show(p, func() { a.showPolicy(p) })
		},
	})

	var in store.DatabasePolicy
	create := &cobra.Command{
		Use:   "create NAME --dbserver SERVER [--database PATTERN] [--deny-table TABLE] [--deny-action ACTION]",
		Short: "Add a policy",
		Args:  nameArg(resourceNameRe, "policy"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !in.Servers.Selects() {
				return usagef("give --dbserver, --dbserver-tag or --all-dbservers")
			}
			in.Name = args[0]
			var out store.DatabasePolicy
			if err := a.call(cmd.Context(), "POST", "/dbpolicies", in, &out); err != nil {
				return err
			}
			return a.show(out, func() { a.showPolicy(out) })
		},
	}
	f := create.Flags()
	f.StringVar(&in.Description, "description", "", "description")
	serverScopeFlags(f, &in.Servers)
	f.StringArrayVar(&in.Databases, "database", nil, "only databases of this name: "+databasePatternHelp+" (repeatable; default all)")
	f.StringArrayVar(&in.DenyTables, "deny-table", nil, "table no agent may take: "+patternHelp+" (repeatable)")
	f.StringSliceVar(&in.DenyActions, "deny-action", nil, "what no agent may do: "+strings.Join(store.DBActions(), ", ")+" (repeatable)")
	c.AddCommand(create, policyUpdateCmd(a))

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a policy: agents are no longer held to it",
		Args:  nameArg(resourceNameRe, "policy"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("dbpolicies", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted policy %s\n", args[0])
			return nil
		},
	})
	return c
}

func policyUpdateCmd(a *App) *cobra.Command {
	var description string
	var all bool
	lists := []struct {
		flag, what string
		get        func(*store.DatabasePolicy) *[]string
		add, rm    []string
	}{
		{flag: "dbserver", what: "database server", get: func(p *store.DatabasePolicy) *[]string { return &p.Servers.Names }},
		{flag: "dbserver-tag", what: "tag of database servers", get: func(p *store.DatabasePolicy) *[]string { return &p.Servers.Tags }},
		{flag: "deny-dbserver", what: "database server it is not about", get: func(p *store.DatabasePolicy) *[]string { return &p.Servers.DenyNames }},
		{flag: "deny-dbserver-tag", what: "tag of database servers it is not about", get: func(p *store.DatabasePolicy) *[]string { return &p.Servers.DenyTags }},
		{flag: "database", what: "database pattern", get: func(p *store.DatabasePolicy) *[]string { return &p.Databases }},
		{flag: "deny-table", what: "denied table", get: func(p *store.DatabasePolicy) *[]string { return &p.DenyTables }},
		{flag: "deny-action", what: "denied action", get: func(p *store.DatabasePolicy) *[]string { return &p.DenyActions }},
	}
	c := &cobra.Command{
		Use:   "update NAME",
		Short: "Change a policy",
		Long: "Changes a policy. Taking its last --deny-table or --deny-action away closes its databases to agents, and taking its last " +
			"--database away makes it about every one: the command says what the policy then does.",
		Args: nameArg(resourceNameRe, "policy"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !localChanged(cmd) {
				return usagef("nothing to change")
			}
			var p store.DatabasePolicy
			if err := a.call(cmd.Context(), "GET", client.Path("dbpolicies", args[0]), nil, &p); err != nil {
				return err
			}
			for _, l := range lists {
				var err error
				if *l.get(&p), err = editList(*l.get(&p), l.add, l.rm, l.what); err != nil {
					return err
				}
			}
			if cmd.Flags().Changed("description") {
				p.Description = description
			}
			if cmd.Flags().Changed("all-dbservers") {
				p.Servers.All = all
			}
			if err := a.call(cmd.Context(), "PUT", client.Path("dbpolicies", args[0]), p, &p); err != nil {
				return err
			}
			return a.show(p, func() { a.showPolicy(p) })
		},
	}
	f := c.Flags()
	f.StringVar(&description, "description", "", "description")
	f.BoolVar(&all, "all-dbservers", false, "every database server (--all-dbservers=false takes that back)")
	for i := range lists {
		l := &lists[i]
		f.StringArrayVar(&l.add, "add-"+l.flag, nil, "add a "+l.what+" (repeatable)")
		f.StringArrayVar(&l.rm, "remove-"+l.flag, nil, "remove a "+l.what+" (repeatable)")
	}
	return c
}

func (a *App) showPolicy(p store.DatabasePolicy) {
	fmt.Fprintf(a.Out, "name:        %s\n", p.Name)
	if p.Description != "" {
		fmt.Fprintf(a.Out, "description: %s\n", p.Description)
	}
	fmt.Fprintf(a.Out, "%s\n", policyText(p))
}
