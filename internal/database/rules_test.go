package database

import (
	"slices"
	"testing"

	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
)

func object(name string) engine.Object { return engine.Object{Name: name} }

func TestRulesKeep(t *testing.T) {
	audit := engine.Object{Schema: "audit", Name: "log"}
	for name, tc := range map[string]struct {
		rules   store.TableRules
		table   engine.Object
		parents []engine.Object
		want    string
	}{
		"all":                {store.TableRules{All: true}, object("orders"), nil, ""},
		"none":               {store.TableRules{}, object("orders"), nil, keptOutside},
		"allowed":            {store.TableRules{Allow: []string{"orders*"}}, object("orders_2026"), nil, ""},
		"outside":            {store.TableRules{Allow: []string{"orders*"}}, object("users"), nil, keptOutside},
		"denied wins":        {store.TableRules{Allow: []string{"*"}, Deny: []string{"users"}}, object("users"), nil, keptOutside},
		"a policy wins":      {store.TableRules{All: true, Policy: []string{"/^us/"}}, object("users"), nil, keptPolicy},
		"in another schema":  {store.TableRules{All: true, Policy: []string{"log"}}, audit, nil, keptPolicy},
		"by its schema":      {store.TableRules{All: true, Policy: []string{"audit.*"}}, audit, nil, keptPolicy},
		"partition":          {store.TableRules{All: true, Policy: []string{"users"}}, object("users_eu"), []engine.Object{object("users")}, keptPolicy},
		"allowed as a child": {store.TableRules{Allow: []string{"orders"}}, object("o_1"), []engine.Object{object("orders")}, ""},
	} {
		r, err := compileRules(tc.rules)
		must(t, err)
		if got := r.keeps(tc.table, tc.parents); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The store checks patterns without siphon, which the CLI may not link.
// What it lets through must compile, or a saved rule would refuse every
// move.
func TestPatternsAgree(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"users", "audit.log", "pay_*", "a?b", "[ab]_x", "/^log_/", "/(?i)secret$/", "*",
		"[", "/(/", "//", "/", "", " ", "a b", `a\`, "a/b", "/a", "[a-", "x[", "é*"} {
		_, compiles := siphon.CompilePatterns([]string{p})
		_, saves := f.st.UpdateDatabasePolicy("personal", func(q *store.DatabasePolicy) error { q.DenyTables = []string{p}; return nil })
		if saves == nil && compiles != nil {
			t.Errorf("%q is saved, but does not compile: %v", p, compiles)
		}
	}
}

func TestSeen(t *testing.T) {
	f := newFixture(t)
	tables := []engine.Table{{Object: object("users")}, {Object: object("orders")}, {Object: object("logs")}, {Object: object("notes")}}
	agent := f.agent(t, "agent",
		store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBRead}, Tables: []string{"orders"}},
		store.DatabaseGrant{Servers: store.Scope{All: true}, Actions: []string{store.DBBackup}, Tables: []string{"logs"}})
	for name, tc := range map[string]struct {
		who  access.Principal
		want []string
	}{
		"owner": {f.owner, []string{keptPolicy, "", "", ""}},
		"agent": {agent, []string{keptPolicy, "", "", keptOutside}},
	} {
		_, db, err := f.use(tc.who, "db/shop", "")
		must(t, err)
		keeps, err := seen(db)
		must(t, err)
		var got []string
		for _, table := range tables {
			got = append(got, keeps(table))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}
