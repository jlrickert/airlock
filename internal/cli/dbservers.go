package cli

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

func dbserverCmd(a *App) *cobra.Command {
	c := noun("dbserver", "Database servers, on your connections or reached directly")
	c.Long = "A database server is recorded with the connection it is on, or as one airlockd connects to itself, and the login airlockd uses. " +
		"Its databases are not recorded: airlock database list asks the server, and commands name one as SERVER/DATABASE.\n\n" +
		"Agent tokens are granted databases with airlock token grant. What no agent may do or take, whatever its token says, is a policy: " +
		"see airlock policy."

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List database servers",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var ds []store.DatabaseServer
			if err := a.call(cmd.Context(), "GET", "/dbservers", nil, &ds); err != nil {
				return err
			}
			return a.show(ds, func() {
				var rows [][]string
				for _, d := range ds {
					rows = append(rows, []string{d.Name, d.Engine, reachedBy(d), orDash(strings.Join(d.Tags, " ")),
						map[bool]string{true: "read-only", false: "-"}[d.ReadOnly], orDash(d.Description)})
				}
				a.table([]string{"NAME", "ENGINE", "REACHED", "TAGS", "WRITES", "DESCRIPTION"}, rows)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "show NAME",
		Short: "Show a server's record, the policies about it, and which tokens may use its databases",
		Args:  nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var d store.DatabaseServer
			if err := a.call(cmd.Context(), "GET", client.Path("dbservers", args[0]), nil, &d); err != nil {
				return err
			}
			var rules wire.DatabaseRules
			if err := a.call(cmd.Context(), "GET", client.Path("dbservers", args[0], "rules"), nil, &rules); err != nil {
				return err
			}
			return a.show(struct {
				store.DatabaseServer
				Rules wire.DatabaseRules `json:"rules"`
			}{d, rules}, func() {
				a.showDatabaseServer(d)
				fmt.Fprintln(a.Out)
				a.showRules(rules)
			})
		},
	})

	var d store.DatabaseServer
	var place placeFlags
	var passwordStdin, noPassword bool
	create := &cobra.Command{
		Use:   "create NAME --host HOST [--connection CONN] --engine ENGINE --user USER",
		Short: "Record a database server (its password from a prompt or --password-stdin)",
		Long: `Records a database server, and the login airlockd uses for it. The password is
read from a prompt, or with --password-stdin.

airlockd connects to --host itself, over TLS with a certificate that is valid
for it; --ca-file gives the certificate authority of a server that is not
signed by a public one. With --connection it goes through an SSH tunnel
instead: --host is then as that connection's server sees it, and 127.0.0.1
when left out.`,
		Args: nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if d.Host == "" && d.Connection == "" || d.Engine == "" || d.User == "" {
				return usagef("--host (or --connection), --engine and --user are required")
			}
			if err := place.readCA(&d); err != nil {
				return err
			}
			in := wire.DatabaseServerCreate{DatabaseServer: d}
			in.Name = args[0]
			if !noPassword {
				var err error
				if in.Password, err = a.readSecret("Password of "+d.User, "--password-stdin", passwordStdin, true); err != nil {
					return err
				}
			}
			var out store.DatabaseServer
			if err := a.call(cmd.Context(), "POST", "/dbservers", in, &out); err != nil {
				return err
			}
			return a.show(out, func() {
				fmt.Fprintf(a.Err, "recorded database server %s; try: airlock dbserver test %s\n", out.Name, out.Name)
			})
		},
	}
	f := create.Flags()
	place.add(create, &d, " (default 127.0.0.1 with --connection)", " (default the engine's)")
	f.StringVar(&d.Engine, "engine", "", strings.Join(store.Engines(), " or "))
	f.StringVar(&d.User, "user", "", "database user airlockd logs in as")
	f.StringVar(&d.Description, "description", "", "description")
	f.StringArrayVar(&d.Tags, "tag", nil, "tag, such as prod (repeatable)")
	f.BoolVar(&d.ReadOnly, "read-only", false, "change none of its databases, for the owner neither")
	f.BoolVar(&passwordStdin, "password-stdin", false, "read the password from stdin (one line)")
	f.BoolVar(&noPassword, "no-password", false, "the server asks this user for none")
	c.AddCommand(create)
	c.AddCommand(dbserverUpdateCmd(a))

	var stdin, remove bool
	password := &cobra.Command{
		Use:   "password NAME",
		Short: "Replace the password airlockd logs in with (from a prompt or --stdin)",
		Args:  nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var in wire.DatabasePassword
			if !remove {
				var err error
				if in.Password, err = a.readSecret("New password for "+args[0], "--stdin", stdin, true); err != nil {
					return err
				}
			}
			var out store.DatabaseServer
			if err := a.call(cmd.Context(), "PUT", client.Path("dbservers", args[0], "password"), in, &out); err != nil {
				return err
			}
			return a.show(out, func() { fmt.Fprintf(a.Err, "changed the password of %s\n", args[0]) })
		},
	}
	password.Flags().BoolVar(&stdin, "stdin", false, "read the password from stdin (one line)")
	password.Flags().BoolVar(&remove, "remove", false, "log in without a password")
	c.AddCommand(password)

	c.AddCommand(&cobra.Command{
		Use:   "delete NAME",
		Short: "Delete a server's record (its databases and their backups stay)",
		Args:  nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.call(cmd.Context(), "DELETE", client.Path("dbservers", args[0]), nil, nil); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "deleted the record of %s\n", args[0])
			return nil
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "test NAME",
		Short: "Log in to a server and show its version",
		Args:  nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			var out wire.DatabaseTest
			if err := a.call(cmd.Context(), "POST", client.Path("dbservers", args[0], "test"), nil, &out); err != nil {
				return err
			}
			return a.show(out, func() { fmt.Fprintf(a.Out, "%s: ok, %s %s\n", out.Server, out.Engine, out.Version) })
		},
	})

	return c
}

// placeFlags are the flags that say where a database server is.
type placeFlags struct {
	direct bool
	caFile string
}

func (p *placeFlags) add(c *cobra.Command, d *store.DatabaseServer, hostDefault, portDefault string) {
	f := c.Flags()
	f.StringVar(&d.Connection, "connection", "", "reach the server through an SSH tunnel, from this connection's server")
	f.StringVar(&d.Host, "host", "", "the server's host, as the connection's server or airlockd sees it"+hostDefault)
	f.IntVar(&d.Port, "port", 0, "the server's port"+portDefault)
	f.BoolVar(&d.Compress, "compress", false, "compress what goes to and from the server, when it offers it (MariaDB and MySQL)")
	f.StringVar(&d.TLS, "tls", "", "without an SSH tunnel: "+strings.Join(store.TLSModes(), ", ")+" (default "+store.TLSVerify+": the certificate must be valid)")
	f.StringVar(&p.caFile, "ca-file", "", "without an SSH tunnel: PEM file of the authorities to go by instead of the system's (empty: the system's)")
	c.MarkFlagsMutuallyExclusive("connection", "tls")
	c.MarkFlagsMutuallyExclusive("connection", "ca-file")
}

func (p *placeFlags) readCA(d *store.DatabaseServer) error {
	if p.caFile == "" {
		return nil
	}
	b, err := readFile(p.caFile)
	d.CA = string(b)
	return err
}

// reachedBy is how a server is reached, for people.
func reachedBy(d store.DatabaseServer) string {
	if d.Direct() {
		return "directly"
	}
	return "SSH tunnel through " + d.Connection
}

func dbserverUpdateCmd(a *App) *cobra.Command {
	var in store.DatabaseServer
	var place placeFlags
	var addTag, rmTag []string
	c := &cobra.Command{
		Use:   "update NAME",
		Short: "Change a server's record",
		Args:  nameArg(resourceNameRe, "database server"),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !localChanged(cmd) {
				return usagef("nothing to change")
			}
			var d store.DatabaseServer
			if err := a.call(cmd.Context(), "GET", client.Path("dbservers", args[0]), nil, &d); err != nil {
				return err
			}
			if err := place.readCA(&in); err != nil {
				return err
			}
			if place.direct && !d.Direct() {
				// What the host was is as the connection's server saw it.
				if in.Host == "" {
					return usagef("--direct needs --host: airlockd connects from where it runs")
				}
				d.Connection = ""
			}
			cmd.Flags().Visit(func(f *pflag.Flag) {
				switch f.Name {
				case "connection":
					d.Connection, d.TLS, d.CA = in.Connection, "", ""
				case "tls":
					if d.TLS = in.TLS; d.TLS != store.TLSVerify {
						d.CA = in.CA
					}
				case "ca-file":
					d.CA = in.CA
				case "compress":
					d.Compress = in.Compress
				case "user":
					d.User = in.User
				case "host":
					d.Host = in.Host
				case "port":
					d.Port = in.Port
				case "description":
					d.Description = in.Description
				case "read-only":
					d.ReadOnly = in.ReadOnly
				}
			})
			var err error
			if d.Tags, err = editList(d.Tags, addTag, rmTag, "tag"); err != nil {
				return err
			}
			if err := a.call(cmd.Context(), "PUT", client.Path("dbservers", args[0]), d, &d); err != nil {
				return err
			}
			return a.show(d, func() { a.showDatabaseServer(d) })
		},
	}
	f := c.Flags()
	place.add(c, &in, "", "")
	f.BoolVar(&place.direct, "direct", false, "connect to the server without an SSH tunnel (with --host)")
	c.MarkFlagsMutuallyExclusive("connection", "direct")
	f.StringVar(&in.User, "user", "", "database user airlockd logs in as")
	f.StringVar(&in.Description, "description", "", "description")
	f.StringArrayVar(&addTag, "add-tag", nil, "add a tag (repeatable)")
	f.StringArrayVar(&rmTag, "remove-tag", nil, "remove a tag (repeatable)")
	f.BoolVar(&in.ReadOnly, "read-only", false, "change none of its databases (--read-only=false allows it)")
	return c
}

func (a *App) showDatabaseServer(d store.DatabaseServer) {
	p := func(k, v string) { fmt.Fprintf(a.Out, "%-13s %s\n", k+":", v) }
	p("name", d.Name)
	if d.Description != "" {
		p("description", d.Description)
	}
	p("engine", d.Engine)
	p("reached", reachedBy(d))
	p("address", net.JoinHostPort(d.Host, strconv.Itoa(d.Port)))
	if d.Direct() {
		tls := d.TLS
		if d.CA != "" {
			tls += ", by its own CA"
		}
		p("tls", tls)
	}
	if d.Compress {
		p("compression", "when the server offers it")
	}
	p("user", d.User)
	password := "none"
	if !d.PasswordSet.IsZero() {
		password = "set " + d.PasswordSet.Local().Format("2006-01-02 15:04")
	}
	p("password", password)
	p("tags", orDash(strings.Join(d.Tags, " ")))
	p("writes", map[bool]string{true: "never (read-only)", false: "allowed"}[d.ReadOnly])
}
