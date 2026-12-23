package store

import (
	"fmt"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
)

// What an agent token may do with databases: the grants it carries, less
// what policies keep back, and what that comes to on one database. Which
// tables a move takes is asked of the database itself, in package
// database; the rules are made here.

// Database actions a grant gives. Any of them also lets the token see
// what the database holds.
const (
	DBRead   = "read"   // transfer out of it
	DBBackup = "backup" // back it up, and restore its backups elsewhere
	DBWrite  = "write"  // transfer and restore into it
	DBCreate = "create" // make it, when its server does not have it
	DBDrop   = "drop"   // drop it
)

// DBActions are the actions, in the order they are offered.
func DBActions() []string { return []string{DBRead, DBBackup, DBWrite, DBCreate, DBDrop} }

func checkDBActions(what string, list *[]string) error {
	*list = normalizeList(*list)
	if len(*list) == 0 {
		*list = nil
	}
	for _, a := range *list {
		if !slices.Contains(DBActions(), a) {
			return invalid("%s: %q must be one of %s", what, a, strings.Join(DBActions(), ", "))
		}
	}
	return nil
}

// DatabaseGrant lets an agent token do Actions with databases: those on
// the servers Servers selects whose names match a pattern of Databases,
// written as DatabasePolicy.Databases. None is every database there, one
// made later too.
type DatabaseGrant struct {
	Servers   Scope    `json:"servers"`
	Databases []string `json:"databases,omitempty"`
	Actions   []string `json:"actions"`
	// Tables, when set, are the only tables the grant gives: patterns, as
	// DatabasePolicy.DenyTables. DenyTables are never given, whatever
	// another grant of the token says of the same databases. What changes
	// a database is about the whole of it and takes neither.
	Tables     []string `json:"tables,omitempty"`
	DenyTables []string `json:"deny_tables,omitempty"`
}

func (g *DatabaseGrant) check() error {
	if err := g.Servers.check("database server", NameRe); err != nil {
		return err
	}
	if !g.Servers.Selects() {
		return invalid("a database grant must name database servers or tags, or all")
	}
	if err := checkPatterns("databases", &g.Databases); err != nil {
		return err
	}
	if err := checkDBActions("actions", &g.Actions); err != nil {
		return err
	}
	if len(g.Actions) == 0 {
		return invalid("a database grant needs actions: %s", strings.Join(DBActions(), ", "))
	}
	if err := checkPatterns("tables", &g.Tables); err != nil {
		return err
	}
	if err := checkPatterns("deny_tables", &g.DenyTables); err != nil {
		return err
	}
	changes := slices.ContainsFunc(g.Actions, func(a string) bool { return a != DBRead && a != DBBackup })
	if changes && len(g.Tables)+len(g.DenyTables) > 0 {
		return invalid("a grant to write, create or drop is about whole databases: put tables and deny_tables in a grant of their own")
	}
	return nil
}

// TableRules are the tables an action may take, as patterns. A table is
// taken when All, or a pattern of Allow, gives it, and no pattern of Deny
// or Policy matches it or a table it is a partition or child of.
type TableRules struct {
	All    bool
	Allow  []string
	Deny   []string
	Policy []string
}

// Any reports whether the rules keep anything back.
func (r TableRules) Any() bool { return !r.All || len(r.Deny)+len(r.Policy) > 0 }

// DatabaseAccess is what a token's grants come to on one database.
type DatabaseAccess struct {
	// Actions are the actions it may do, with the tables each may take.
	Actions map[string]TableRules
	// Beside is set when a rule keeps something on the server from the
	// token and databases there can read each other, so that what it writes
	// to one could reach what is kept from it in another.
	Beside bool
}

// Sees reports whether the token may see the database at all.
func (a DatabaseAccess) Sees() bool { return len(a.Actions) > 0 }

// Limited reports whether any action keeps a table back.
func (a DatabaseAccess) Limited() bool {
	for _, r := range a.Actions {
		if r.Any() {
			return true
		}
	}
	return false
}

// Refuses says why the token may not do action with the database, or "".
func (a DatabaseAccess) Refuses(action string) string {
	switch {
	case !a.Sees():
		return "token does not reach this database"
	case action == "":
		return ""
	}
	if _, ok := a.Actions[action]; !ok {
		return "token does not allow " + action + " on this database"
	}
	if action == DBRead || action == DBBackup {
		return ""
	}
	// What is written may carry a trigger or a function, which could copy
	// a table the token may not take into one it may.
	if a.Limited() {
		return "the database has tables this token may not take, so it may not change it"
	}
	if a.Beside {
		return "the server has databases with something this token may not take, so it may not change one beside them"
	}
	return ""
}

// ReachesDatabases reports whether the token has a grant on the server,
// which is reached through conn: an empty one for a server airlockd
// connects to itself (see DatabaseServer.Via). A deny in any grant that
// would select the server refuses all of them, and so does a token that
// denies the connection by name or tag. The token need not reach the connection otherwise: that
// would give it the scripts there too.
func (t *Token) ReachesDatabases(d *DatabaseServer, conn *Connection) bool {
	if t.Kind != TokenAgent || slices.Contains(t.Connections.DenyNames, conn.Name) ||
		spec.FirstTag(conn.Tags, t.Connections.DenyTags) != "" {
		return false
	}
	reaches := false
	for _, g := range t.Databases {
		reason := g.Servers.Reason(d.Name, d.Tags)
		if reason == "" {
			continue
		}
		if !Allowed(reason) {
			return false
		}
		reaches = true
	}
	return reaches
}

// DatabaseAccess works out what the token may do with a database on d,
// which is on conn.
func (t *Token) DatabaseAccess(d *DatabaseServer, database string, conn *Connection, policies []DatabasePolicy) DatabaseAccess {
	var out DatabaseAccess
	if !t.ReachesDatabases(d, conn) {
		return out
	}
	actions := map[string]TableRules{}
	var deny, kept, refused []string
	for _, g := range t.Databases {
		if !Allowed(g.Servers.Reason(d.Name, d.Tags)) {
			continue
		}
		if matchesDatabase(g.Databases, d.Engine, database, true) {
			deny = append(deny, g.DenyTables...)
		}
		if !matchesDatabase(g.Databases, d.Engine, database, false) {
			continue
		}
		for _, a := range g.Actions {
			r := actions[a]
			r.All = r.All || len(g.Tables) == 0
			r.Allow = append(r.Allow, g.Tables...)
			actions[a] = r
		}
	}
	for _, p := range policies {
		if !p.Covers(d, database) {
			continue
		}
		if p.Closes() {
			return out
		}
		kept, refused = append(kept, p.DenyTables...), append(refused, p.DenyActions...)
	}
	for a, r := range actions {
		if slices.Contains(refused, a) {
			delete(actions, a)
			continue
		}
		if r.All {
			r.Allow = nil
		}
		r.Allow, r.Deny, r.Policy = normalizeList(r.Allow), normalizeList(deny), normalizeList(kept)
		actions[a] = r
	}
	out.Actions = actions
	out.Beside = d.Engine == EngineMariaDB && t.KeptBack(d, conn, policies)
	return out
}

// DatabaseOffers are, by action, the patterns of the databases on d the
// token may do it with; "*" is every database. It is for showing what to
// ask for. A rule that is about some of the databases a pattern matches is
// not in it: DatabaseAccess decides.
func (t *Token) DatabaseOffers(d *DatabaseServer, conn *Connection, policies []DatabasePolicy) map[string][]string {
	out := map[string][]string{}
	if !t.ReachesDatabases(d, conn) {
		return out
	}
	every := func(databases []string) bool { return len(databases) == 0 || slices.Contains(databases, "*") }
	var refused []string
	limited := d.ReadOnly || d.Engine == EngineMariaDB && t.KeptBack(d, conn, policies)
	for _, p := range policies {
		if !p.OnServer(d) || !every(p.Databases) {
			continue
		}
		if p.Closes() {
			return out
		}
		refused, limited = append(refused, p.DenyActions...), limited || len(p.DenyTables) > 0
	}
	for _, g := range t.Databases {
		if Allowed(g.Servers.Reason(d.Name, d.Tags)) {
			limited = limited || every(g.Databases) && len(g.DenyTables) > 0
		}
	}
	for _, g := range t.Databases {
		if !Allowed(g.Servers.Reason(d.Name, d.Tags)) {
			continue
		}
		for _, a := range g.Actions {
			if slices.Contains(refused, a) || limited && a != DBRead && a != DBBackup {
				continue
			}
			if every(g.Databases) {
				out[a] = append(out[a], "*")
				continue
			}
			for _, name := range g.Databases {
				_, isExpr := expression(name)
				if exact := !isExpr && !strings.ContainsAny(name, `*?[\`); exact {
					if acc := t.DatabaseAccess(d, name, conn, policies); acc.Refuses(a) != "" {
						continue
					}
				}
				out[a] = append(out[a], name)
			}
		}
	}
	for a, names := range out {
		if out[a] = normalizeList(names); slices.Contains(names, "*") {
			out[a] = []string{"*"}
		}
	}
	return out
}

// KeptBack reports whether a rule keeps tables, or whole databases, on the
// server from the token, which has a grant there. It goes by the rules
// alone: whether there is such a database is for the server to say.
func (t *Token) KeptBack(d *DatabaseServer, conn *Connection, policies []DatabasePolicy) bool {
	if !t.ReachesDatabases(d, conn) {
		return false
	}
	for _, g := range t.Databases {
		if len(g.Tables)+len(g.DenyTables) > 0 && Allowed(g.Servers.Reason(d.Name, d.Tags)) {
			return true
		}
	}
	return slices.ContainsFunc(policies, func(p DatabasePolicy) bool { return p.keepsBack() && p.OnServer(d) })
}

// DatabaseBypass is another grant of a token that gets around what is
// kept from it on a database server.
type DatabaseBypass struct {
	Server     string `json:"server"`
	Connection string `json:"connection"`
	// What is the way around: "a shell", "tunnel port 5432".
	What string `json:"what"`
	// Refused is false for what airlock cannot judge, such as scripts: it
	// is the owner's to look at.
	Refused bool `json:"refused"`
}

func (b DatabaseBypass) String() string {
	return fmt.Sprintf("%s on connection %s reaches database server %s", b.What, b.Connection, b.Server)
}

// DatabaseBypasses lists the ways the token has around the rules on d: its
// other grants on the machine the server is on, or is reached through,
// whichever connection leads there. It is empty when no rule keeps
// anything there from it.
func (t *Token) DatabaseBypasses(d *DatabaseServer, conns []Connection, policies []DatabasePolicy) []DatabaseBypass {
	via, ok := d.Via(conns)
	if !ok || !t.KeptBack(d, &via, policies) {
		return nil
	}
	var out []DatabaseBypass
	for _, c := range conns {
		// The machine it is reached through can see it, and so can its own.
		if (d.Direct() || !sameHost(c.Host, via.Host)) && !sameHost(c.Host, d.machine(conns)) {
			continue
		}
		add := func(refused bool, format string, args ...any) {
			out = append(out, DatabaseBypass{Server: d.Name, Connection: c.Name, What: fmt.Sprintf(format, args...), Refused: refused})
		}
		if t.AllowsShell(&c) {
			add(true, "a shell")
		}
		// A database server on another port may listen on its engine's own as
		// well.
		for _, port := range slices.Compact(slices.Sorted(slices.Values([]int{d.Port, enginePorts[d.Engine]}))) {
			if t.AllowsPort(&c, port) {
				add(true, "tunnel port %d", port)
			}
		}
		for _, name := range t.Services {
			if !t.AllowsService(&c, name) {
				continue
			}
			switch c.Services[name].Kind() {
			case ServiceSocket:
				add(true, "service %s, a socket,", name)
			case ServiceScript:
				add(false, "service %s, a script,", name)
			}
		}
		if t.AllowsConnection(&c) && t.Tools.Selects() {
			add(false, "the scripts and file tools")
		}
	}
	return out
}

// checkBypasses refuses a change that leaves an agent token with something
// kept from it on a database server and a way around that. Every save that
// could make one runs it last, on what it is about to leave behind.
func checkBypasses(tx *bolt.Tx) error {
	servers, err := listJSON[DatabaseServer](tx.Bucket(bDatabaseServers))
	if err != nil || len(servers) == 0 {
		return err
	}
	policies, err := listJSON[DatabasePolicy](tx.Bucket(bDatabasePolicies))
	if err != nil {
		return err
	}
	conns, err := listJSON[Connection](tx.Bucket(bConnections))
	if err != nil {
		return err
	}
	tokens, err := listTokens(tx.Bucket(bTokens))
	if err != nil {
		return err
	}
	for _, t := range tokens {
		if len(t.Databases) == 0 {
			continue
		}
		for _, d := range servers {
			for _, b := range t.DatabaseBypasses(&d, conns, policies) {
				if b.Refused {
					return invalid("token %s may not take everything on database server %s, and %s on connection %s would get around that",
						t.Name, b.Server, b.What, b.Connection)
				}
			}
		}
	}
	return nil
}
