package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func agentWith(grants ...DatabaseGrant) Token {
	return Token{Name: "agent", Kind: TokenAgent, Databases: grants}
}

func TestMatchesDatabase(t *testing.T) {
	for _, c := range []struct {
		pattern, name     string
		matches, mariaDen bool // as written, and as a deny on MariaDB
	}{
		{"shop", "shop", true, true},
		{"shop", "Shop", false, true},
		{"Shop", "shop", false, true},
		{"shop", "shop2", false, false},
		{"jr_*", "jr_a/b", true, true},
		{"jr_*", "JR_a", false, true},
		{"/^shop_/", "shop_x", true, true},
		{"/^shop_/", "SHOP_x", false, true},
		{"/^shop_/", "a_shop_x", false, false},
		{"a?b", "a/b", true, true},
	} {
		if got := matchesDatabase([]string{c.pattern}, EngineMariaDB, c.name, false); got != c.matches {
			t.Errorf("%s allows %s: %v", c.pattern, c.name, got)
		}
		if got := matchesDatabase([]string{c.pattern}, EnginePostgreSQL, c.name, true); got != c.matches {
			t.Errorf("%s denies %s on PostgreSQL: %v", c.pattern, c.name, got)
		}
		if got := matchesDatabase([]string{c.pattern}, EngineMariaDB, c.name, true); got != c.mariaDen {
			t.Errorf("%s denies %s on MariaDB: %v", c.pattern, c.name, got)
		}
	}
	if !matchesDatabase(nil, EnginePostgreSQL, "x", false) {
		t.Error("no patterns must match every database")
	}
}

func TestDatabaseAccess(t *testing.T) {
	conn := Connection{Name: "web-1", Tags: []string{"office"}}
	test := DatabaseServer{Name: "test", Engine: EnginePostgreSQL, Tags: []string{"data"}}
	dev := DatabaseServer{Name: "dev", Engine: EnginePostgreSQL}
	maria := DatabaseServer{Name: "maria", Engine: EngineMariaDB}
	all := Scope{All: true}
	onTest, onDev, onMaria := Scope{Names: []string{"test"}}, Scope{Names: []string{"dev"}}, Scope{Names: []string{"maria"}}
	personal := DatabasePolicy{Name: "personal", Servers: Scope{Tags: []string{"data"}}, DenyTables: []string{"users"}}
	closed := DatabasePolicy{Name: "closed", Servers: all, Databases: []string{"payroll"}}
	keep := DatabasePolicy{Name: "keep", Servers: all, DenyActions: []string{DBDrop}}
	jr := DatabaseGrant{Servers: onDev, Databases: []string{"jr_*"}, Actions: []string{DBCreate, DBWrite, DBDrop}}
	jrMaria := jr
	jrMaria.Servers = onMaria
	read := DatabaseGrant{Servers: all, Actions: []string{DBRead}}

	for _, c := range []struct {
		name     string
		tok      Token
		server   DatabaseServer
		database string
		action   string
		policies []DatabasePolicy
		ok       bool
	}{
		{"no grants", agentWith(), test, "shop", "", nil, false},
		{"named server", agentWith(DatabaseGrant{Servers: onTest, Actions: []string{DBRead}}), test, "shop", DBRead, nil, true},
		{"by tag", agentWith(DatabaseGrant{Servers: Scope{Tags: []string{"data"}}, Actions: []string{DBRead}}), test, "shop", DBRead, nil, true},
		{"another server", agentWith(DatabaseGrant{Servers: onTest, Actions: []string{DBRead}}), dev, "shop", DBRead, nil, false},
		{"any action sees", agentWith(DatabaseGrant{Servers: onTest, Actions: []string{DBBackup}}), test, "shop", "", nil, true},
		{"another action", agentWith(read), test, "shop", DBBackup, nil, false},
		{"creating a name of the pattern", agentWith(jr), dev, "jr_1", DBCreate, nil, true},
		{"writing one", agentWith(jr), dev, "jr_1", DBWrite, nil, true},
		{"dropping one", agentWith(jr), dev, "jr_1", DBDrop, nil, true},
		{"creating another name", agentWith(jr), dev, "shop", DBCreate, nil, false},
		{"seeing another name", agentWith(jr), dev, "shop", "", nil, false},
		{"another case is another name", agentWith(jrMaria), maria, "JR_1", DBWrite, nil, false},
		{"a server denied by another grant", agentWith(read,
			DatabaseGrant{Servers: Scope{All: true, DenyTags: []string{"data"}}, Actions: []string{DBRead}}), test, "shop", DBRead, nil, false},

		{"read where a policy denies tables", agentWith(read), test, "shop", DBRead, []DatabasePolicy{personal}, true},
		{"write there", agentWith(DatabaseGrant{Servers: all, Actions: []string{DBWrite}}), test, "shop", DBWrite, []DatabasePolicy{personal}, false},
		{"write on a server it is not about", agentWith(jr), dev, "jr_1", DBWrite, []DatabasePolicy{personal, closed}, true},
		{"a closed database", agentWith(read), test, "payroll", "", []DatabasePolicy{closed}, false},
		{"one beside it", agentWith(read), test, "shop", DBRead, []DatabasePolicy{closed}, true},
		{"a denied action", agentWith(jr), dev, "jr_1", DBDrop, []DatabasePolicy{keep}, false},
		{"another one", agentWith(jr), dev, "jr_1", DBWrite, []DatabasePolicy{keep}, true},

		// On MariaDB what is written to one database can read another.
		{"mariadb", agentWith(jrMaria), maria, "jr_1", DBWrite, []DatabasePolicy{personal, keep}, true},
		{"mariadb beside a closed one", agentWith(jrMaria), maria, "jr_1", DBWrite, []DatabasePolicy{closed}, false},
		{"mariadb drop beside a closed one", agentWith(jrMaria), maria, "jr_1", DBDrop, []DatabasePolicy{closed}, false},
		{"mariadb beside another grant's tables", agentWith(jrMaria,
			DatabaseGrant{Servers: onMaria, Databases: []string{"shop"}, Actions: []string{DBRead}, DenyTables: []string{"x"}}),
			maria, "jr_1", DBWrite, nil, false},
		{"a policy in another case", agentWith(DatabaseGrant{Servers: onMaria, Actions: []string{DBRead}}), maria, "PayRoll", DBRead, []DatabasePolicy{closed}, false},
	} {
		for i := range c.tok.Databases {
			if err := c.tok.Databases[i].check(); err != nil {
				t.Fatal(err)
			}
		}
		if why := c.tok.DatabaseAccess(&c.server, c.database, &conn, c.policies).Refuses(c.action); (why == "") != c.ok {
			t.Errorf("%s: %q", c.name, why)
		}
	}

	denied := agentWith(read)
	denied.Connections = Scope{DenyTags: []string{"office"}}
	if denied.DatabaseAccess(&test, "shop", &conn, nil).Sees() {
		t.Error("a token that denies the connection reached its databases")
	}

	// Tables: grants add up by action, denies apply to every action, on
	// the databases each is about.
	tok := agentWith(
		DatabaseGrant{Servers: all, Actions: []string{DBRead}, Tables: []string{"orders"}},
		DatabaseGrant{Servers: all, Databases: []string{"shop"}, Actions: []string{DBRead, DBBackup}, Tables: []string{"items"}, DenyTables: []string{"notes"}},
	)
	got := tok.DatabaseAccess(&test, "shop", &conn, []DatabasePolicy{personal}).Actions
	if r := got[DBRead]; r.All || !slices.Equal(r.Allow, []string{"items", "orders"}) || !slices.Equal(r.Deny, []string{"notes"}) ||
		!slices.Equal(r.Policy, []string{"users"}) {
		t.Errorf("read: %+v", r)
	}
	if r := got[DBBackup]; !slices.Equal(r.Allow, []string{"items"}) {
		t.Errorf("backup: %+v", r)
	}
	if r := tok.DatabaseAccess(&test, "crm", &conn, nil).Actions[DBRead]; len(r.Deny) != 0 || !slices.Equal(r.Allow, []string{"orders"}) {
		t.Errorf("another database: %+v", r)
	}
	// A deny holds in any case on MariaDB, though the grant it is in gives
	// only the name as written.
	tok = agentWith(DatabaseGrant{Servers: all, Actions: []string{DBRead}},
		DatabaseGrant{Servers: all, Databases: []string{"Shop"}, Actions: []string{DBRead}, DenyTables: []string{"users"}})
	if r := tok.DatabaseAccess(&maria, "shop", &conn, nil).Actions[DBRead]; !r.Any() {
		t.Error("another case got around a denied table")
	}
}

// What a token may ask for, as far as that is known without a server.
func TestDatabaseOffers(t *testing.T) {
	conn := Connection{Name: "web-1"}
	all := Scope{All: true}
	read := DatabaseGrant{Servers: all, Actions: []string{DBRead}}
	jr := DatabaseGrant{Servers: all, Databases: []string{"jr_*", "shop"}, Actions: []string{DBRead, DBCreate, DBWrite}}
	policy := func(p DatabasePolicy) []DatabasePolicy { p.Servers = all; return []DatabasePolicy{p} }
	for name, c := range map[string]struct {
		server   DatabaseServer
		tok      Token
		policies []DatabasePolicy
		want     string
	}{
		"nothing granted":        {DatabaseServer{}, agentWith(), nil, ""},
		"every database":         {DatabaseServer{}, agentWith(read, jr), nil, "create:jr_*,shop read:* write:jr_*,shop"},
		"read-only server":       {DatabaseServer{ReadOnly: true}, agentWith(jr), nil, "read:jr_*,shop"},
		"closed":                 {DatabaseServer{}, agentWith(jr), policy(DatabasePolicy{}), ""},
		"an action denied":       {DatabaseServer{}, agentWith(jr), policy(DatabasePolicy{DenyActions: []string{DBRead}}), "create:jr_*,shop write:jr_*,shop"},
		"a table denied":         {DatabaseServer{}, agentWith(jr), policy(DatabasePolicy{DenyTables: []string{"users"}}), "read:jr_*,shop"},
		"a table of one denied":  {DatabaseServer{}, agentWith(jr), policy(DatabasePolicy{Databases: []string{"shop"}, DenyTables: []string{"users"}}), "create:jr_* read:jr_*,shop write:jr_*"},
		"beside one, on MariaDB": {DatabaseServer{Engine: EngineMariaDB}, agentWith(jr), policy(DatabasePolicy{Databases: []string{"hr"}}), "read:jr_*,shop"},
	} {
		if c.server.Engine == "" {
			c.server.Engine = EnginePostgreSQL
		}
		c.server.Name = "db"
		var got []string
		for a, names := range c.tok.DatabaseOffers(&c.server, &conn, c.policies) {
			got = append(got, a+":"+strings.Join(names, ","))
		}
		slices.Sort(got)
		if g := strings.Join(got, " "); g != c.want {
			t.Errorf("%s: %q, want %q", name, g, c.want)
		}
	}
}

func TestDatabaseGrantChecks(t *testing.T) {
	s := open(t)
	fixture(t, s)
	all := Scope{All: true}
	for what, g := range map[string]DatabaseGrant{
		"no servers":         {Actions: []string{DBRead}},
		"only denies":        {Servers: Scope{DenyNames: []string{"test"}}, Actions: []string{DBRead}},
		"no actions":         {Servers: all},
		"unknown action":     {Servers: all, Actions: []string{"query"}},
		"bad pattern":        {Servers: all, Actions: []string{DBRead}, DenyTables: []string{"/(/"}},
		"bad database":       {Servers: all, Actions: []string{DBRead}, Databases: []string{"a["}},
		"empty database":     {Servers: all, Actions: []string{DBRead}, Databases: []string{""}},
		"write with tables":  {Servers: all, Actions: []string{DBWrite}, Tables: []string{"orders"}},
		"create with tables": {Servers: all, Actions: []string{DBRead, DBCreate}, DenyTables: []string{"orders"}},
	} {
		if _, _, err := s.CreateToken(agentWith(g)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	owner := agentWith(DatabaseGrant{Servers: all, Actions: []string{DBRead}})
	owner.Kind = TokenOwner
	if _, _, err := s.CreateToken(owner); !errors.Is(err, ErrInvalid) {
		t.Errorf("an owner token with grants: %v", err)
	}
}

func TestDatabasePolicies(t *testing.T) {
	s := open(t)
	for what, p := range map[string]DatabasePolicy{
		"no servers":     {Name: "p", DenyTables: []string{"users"}},
		"a bad name":     {Name: "a b", Servers: Scope{All: true}},
		"unknown action": {Name: "p", Servers: Scope{All: true}, DenyActions: []string{"query"}},
		"two lines":      {Name: "p", Servers: Scope{All: true}, DenyTables: []string{"a\nb"}},
		"bad databases":  {Name: "p", Servers: Scope{All: true}, Databases: []string{"/(/"}},
	} {
		if _, err := s.CreateDatabasePolicy(p); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", what, err)
		}
	}
	p := must[DatabasePolicy](t)(s.CreateDatabasePolicy(DatabasePolicy{Name: "personal", Servers: Scope{Tags: []string{"prod"}},
		DenyTables: []string{"users", "pay_*", "users"}}))
	if !slices.Equal(p.DenyTables, []string{"pay_*", "users"}) || !slices.Equal(p.Servers.Tags, []string{"prod"}) || p.Created.IsZero() {
		t.Errorf("created %+v", p)
	}
	if _, err := s.CreateDatabasePolicy(p); !errors.Is(err, ErrExists) {
		t.Errorf("twice: %v", err)
	}
	if _, err := s.UpdateDatabasePolicy("personal", func(p *DatabasePolicy) error { p.Name = "x"; return nil }); !errors.Is(err, ErrInvalid) {
		t.Errorf("renamed: %v", err)
	}
	p = must[DatabasePolicy](t)(s.UpdateDatabasePolicy("personal", func(p *DatabasePolicy) error { p.DenyTables = nil; return nil }))
	if !p.Closes() || len(must[[]DatabasePolicy](t)(s.ListDatabasePolicies())) != 1 {
		t.Errorf("updated %+v", p)
	}
	if err := s.DeleteDatabasePolicy("personal"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetDatabasePolicy("personal"); !errors.Is(err, ErrNotFound) {
		t.Errorf("after deleting: %v", err)
	}
	if err := s.DeleteDatabasePolicy("personal"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted twice: %v", err)
	}
}

// Whichever side makes the way around, the save is refused and nothing of
// it stays.
func TestDatabaseBypassRefused(t *testing.T) {
	users := DatabasePolicy{Name: "users", Servers: Scope{All: true}, DenyTables: []string{"users"}}
	setup := func(t *testing.T) *Store {
		s := open(t)
		fixture(t, s)
		if _, err := s.UpdateConnection("web-1", func(c *Connection) error {
			c.AllowShell, c.TunnelPorts = true, []int{5432, 8080}
			c.Services = map[string]Service{"pg": {Socket: "/run/pg"}, "web": {Port: 8080}, "sql": {Port: 5432}}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		must[DatabaseServer](t)(s.CreateDatabaseServer(shopServer("test")))
		must[DatabasePolicy](t)(s.CreateDatabasePolicy(users))
		return s
	}
	reads := DatabaseGrant{Servers: Scope{All: true}, Actions: []string{DBRead}}
	web1 := Scope{Names: []string{"web-1"}}
	refused := func(t *testing.T, err error, what string) {
		t.Helper()
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), what) {
			t.Errorf("want a refusal over %q, got %v", what, err)
		}
	}

	for name, c := range map[string]struct {
		change func(*Token)
		what   string // "" is allowed
	}{
		"shell":              {func(t *Token) { t.Shell = true }, "a shell"},
		"port":               {func(t *Token) { t.TunnelPorts = []int{5432} }, "tunnel port 5432"},
		"port service":       {func(t *Token) { t.Services = []string{"sql"} }, "tunnel port 5432"},
		"socket service":     {func(t *Token) { t.Services = []string{"pg"} }, "service pg"},
		"another port":       {func(t *Token) { t.TunnelPorts, t.Services = []int{8080}, []string{"web"} }, ""},
		"scripts are warned": {func(t *Token) { t.Tools = Scope{All: true} }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			s := setup(t)
			tok := agentWith(reads)
			tok.Connections = web1
			c.change(&tok)
			_, _, err := s.CreateToken(tok)
			if c.what == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			refused(t, err, c.what)
			if _, err := s.GetToken("agent"); !errors.Is(err, ErrNotFound) {
				t.Error("the refused token was kept")
			}
			// Without a rule, or with one on actions that change, there is
			// nothing to get around.
			if _, err := s.UpdateDatabasePolicy("users", func(p *DatabasePolicy) error {
				p.DenyTables, p.DenyActions = nil, []string{DBDrop}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.CreateToken(tok); err != nil {
				t.Fatal(err)
			}
			// Denying a table later is refused from the policy's side, new or
			// changed, and so is closing a database,
			_, err = s.UpdateDatabasePolicy("users", func(p *DatabasePolicy) error { *p = users; return nil })
			refused(t, err, c.what)
			_, err = s.CreateDatabasePolicy(DatabasePolicy{Name: "closed", Servers: Scope{All: true}, Databases: []string{"payroll"}})
			refused(t, err, c.what)
			// and a rule of the token's own from the token's.
			_, err = s.UpdateToken("agent", func(t *Token) error { t.Databases[0].DenyTables = []string{"users"}; return nil })
			refused(t, err, c.what)
		})
	}

	t.Run("server", func(t *testing.T) {
		s := setup(t)
		if _, err := s.UpdateDatabasePolicy("users", func(p *DatabasePolicy) error { p.Servers = Scope{Tags: []string{"prod"}}; return nil }); err != nil {
			t.Fatal(err)
		}
		tok := agentWith(reads)
		tok.Connections, tok.Shell = web1, true
		if _, _, err := s.CreateToken(tok); err != nil {
			t.Fatal(err)
		}
		// The tag puts the server under the policy.
		_, err := s.UpdateDatabaseServer("test", func(d *DatabaseServer) error { d.Tags = []string{"prod"}; return nil })
		refused(t, err, "a shell")
		another := shopServer("prod")
		another.Port, another.Tags = 5433, []string{"prod"}
		_, err = s.CreateDatabaseServer(another)
		refused(t, err, "a shell")
	})

	t.Run("connection", func(t *testing.T) {
		s := setup(t)
		tok := agentWith(reads)
		tok.Connections, tok.Shell = Scope{Tags: []string{"dev"}}, true
		if _, _, err := s.CreateToken(tok); err != nil {
			t.Fatal(err)
		}
		conn := must[Connection](t)(s.GetConnection("web-1"))
		_, err := s.UpdateConnection("web-1", func(c *Connection) error { c.Tags = []string{"dev"}; return nil })
		refused(t, err, "a shell")
		// Another connection to the same machine is the same way around.
		conn.Name, conn.Tags, conn.User = "web-1-root", []string{"dev"}, "root"
		_, err = s.CreateConnection(conn)
		refused(t, err, "a shell on connection web-1-root")
		_, err = s.ImportConnections([]Connection{conn}, false)
		refused(t, err, "a shell on connection web-1-root")
		conn.Host = "elsewhere"
		if _, err := s.CreateConnection(conn); err != nil {
			t.Errorf("another machine: %v", err)
		}
		// Until the database server is on that one, reached over the network.
		_, err = s.UpdateDatabaseServer("test", func(d *DatabaseServer) error { d.Host = "Elsewhere"; return nil })
		refused(t, err, "a shell on connection web-1-root")
	})

	// Of a server airlockd connects to itself, its own machine is the one to
	// mind, and no connection's denies are about it.
	t.Run("direct", func(t *testing.T) {
		s := setup(t)
		conn := must[Connection](t)(s.GetConnection("web-1"))
		_, err := s.UpdateDatabaseServer("test", func(d *DatabaseServer) error {
			d.Connection, d.Host = "", "db.example.com"
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		tok := agentWith(reads)
		tok.Connections, tok.Shell = Scope{All: true, DenyNames: []string{"web-2"}}, true
		tok, _, err = s.CreateToken(tok)
		if err != nil {
			t.Fatal(err)
		}
		d := must[DatabaseServer](t)(s.GetDatabaseServer("test"))
		if !tok.DatabaseAccess(&d, "shop", &Connection{}, nil).Sees() {
			t.Error("the grant does not reach it")
		}
		conn.Name, conn.Host = "db-host", "DB.example.com"
		_, err = s.CreateConnection(conn)
		refused(t, err, "a shell on connection db-host")
	})

	t.Run("warnings", func(t *testing.T) {
		conns := []Connection{{Name: "web-1", Host: "h", Services: map[string]Service{"dump": {Script: "db_dump"}}}}
		d := DatabaseServer{Name: "test", Connection: "web-1", Engine: EnginePostgreSQL, Host: "127.0.0.1", Port: 5432}
		tok := agentWith(reads)
		tok.Connections, tok.Tools, tok.Services = web1, Scope{All: true}, []string{"dump"}
		got := tok.DatabaseBypasses(&d, conns, []DatabasePolicy{users})
		if len(got) != 2 || got[0].Refused || got[1].Refused {
			t.Errorf("%+v", got)
		}
		if got := tok.DatabaseBypasses(&d, conns, nil); got != nil {
			t.Errorf("without a rule: %+v", got)
		}
	})
}
