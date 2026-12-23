package store

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// bDatabasePolicies holds policies by name.
var bDatabasePolicies = bucket("database_policies")

// DatabasePolicy keeps agents from databases, or from something of them,
// whatever their tokens grant. It gives nothing, and the owner is not
// bound by it.
type DatabasePolicy struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// Servers selects the servers it is about, and Databases the databases
	// on them: patterns, a name (shop), a glob (shop_*) or a regular
	// expression between slashes (/^shop_/). None is every database.
	Servers   Scope    `json:"servers"`
	Databases []string `json:"databases,omitempty"`
	// DenyTables are patterns of tables no agent may take anything of. A
	// name without a schema matches in every schema. DenyActions are
	// actions no agent may do. With neither, the databases are closed to
	// agents.
	DenyTables  []string  `json:"deny_tables,omitempty"`
	DenyActions []string  `json:"deny_actions,omitempty"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

// Closes reports whether the policy keeps agents out altogether.
func (p *DatabasePolicy) Closes() bool { return len(p.DenyTables)+len(p.DenyActions) == 0 }

// OnServer reports whether the policy is about databases on the server.
func (p *DatabasePolicy) OnServer(d *DatabaseServer) bool {
	return Allowed(p.Servers.Reason(d.Name, d.Tags))
}

// Covers reports whether the policy is about the database on the server.
func (p *DatabasePolicy) Covers(d *DatabaseServer, database string) bool {
	return p.OnServer(d) && matchesDatabase(p.Databases, d.Engine, database, true)
}

// keepsBack reports whether the policy keeps something of a database from
// agents, and not only what they may change.
func (p *DatabasePolicy) keepsBack() bool {
	return p.Closes() || len(p.DenyTables) > 0 || slices.Contains(p.DenyActions, DBRead)
}

func (p *DatabasePolicy) check() error {
	if err := checkName("policy", p.Name); err != nil {
		return err
	}
	if len(p.Description) > 200 || strings.ContainsAny(p.Description, "\r\n\x00") {
		return invalid("description must be one line of at most 200 characters")
	}
	if err := p.Servers.check("database server", NameRe); err != nil {
		return err
	}
	if !p.Servers.Selects() {
		return invalid("a policy must name database servers or tags, or all")
	}
	if err := checkPatterns("databases", &p.Databases); err != nil {
		return err
	}
	if err := checkPatterns("deny_tables", &p.DenyTables); err != nil {
		return err
	}
	return checkDBActions("deny_actions", &p.DenyActions)
}

// checkPatterns normalizes a list of table or database patterns and
// refuses one that could not be matched. Tables are matched as siphon's
// selections are.
func checkPatterns(what string, list *[]string) error {
	*list = normalizeList(*list)
	if len(*list) == 0 {
		*list = nil
	}
	for _, p := range *list {
		if p == "" || len(p) > 256 || strings.ContainsFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return invalid("%s: a pattern is 1 to 256 characters, without control characters", what)
		}
		if re, ok := expression(p); ok {
			if _, err := regexp.Compile(re); err != nil {
				return invalid("%s: pattern %s: %v", what, p, err)
			}
		} else if _, err := path.Match(p, ""); err != nil {
			return invalid("%s: pattern %s: %v", what, p, err)
		}
	}
	return nil
}

// expression is the regular expression of a pattern between slashes.
func expression(p string) (string, bool) {
	if len(p) > 2 && strings.HasPrefix(p, "/") && strings.HasSuffix(p, "/") {
		return p[1 : len(p)-1], true
	}
	return "", false
}

// matchesDatabase reports whether a pattern matches the database's name;
// no patterns match every one. Some MariaDB servers take Shop and shop for
// one database, so where a match denies (deny), case does not matter there.
func matchesDatabase(patterns []string, engine, name string, deny bool) bool {
	if len(patterns) == 0 {
		return true
	}
	fold := deny && engine == EngineMariaDB
	for _, p := range patterns {
		if re, ok := expression(p); ok {
			if fold {
				re = "(?i:" + re + ")"
			}
			if ok, err := regexp.MatchString(re, name); ok || err != nil && deny {
				return true
			}
			continue
		}
		p, n := p, name
		if fold {
			p, n = strings.ToLower(p), strings.ToLower(n)
		}
		// A * is to take a slash too, which path.Match keeps apart. Neither
		// side can hold a control character.
		p, n = strings.ReplaceAll(p, "/", "\x01"), strings.ReplaceAll(n, "/", "\x01")
		if ok, _ := path.Match(p, n); ok || p == n {
			return true
		}
	}
	return false
}

// CreateDatabasePolicy adds a policy.
func (s *Store) CreateDatabasePolicy(p DatabasePolicy) (DatabasePolicy, error) {
	err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabasePolicies)
		if b.Get([]byte(p.Name)) != nil {
			return exists("policy", p.Name)
		}
		if err := p.check(); err != nil {
			return err
		}
		p.Created = s.now()
		p.Updated = p.Created
		if err := putJSON(b, []byte(p.Name), p); err != nil {
			return err
		}
		return checkBypasses(tx)
	})
	return p, err
}

// UpdateDatabasePolicy applies fn to a policy and saves it.
func (s *Store) UpdateDatabasePolicy(name string, fn func(*DatabasePolicy) error) (DatabasePolicy, error) {
	var p DatabasePolicy
	err := s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabasePolicies)
		old, found, err := getJSON[DatabasePolicy](b, name)
		if err == nil && !found {
			err = notFound("policy", name)
		}
		if err != nil {
			return err
		}
		p = old
		if err := fn(&p); err != nil {
			return err
		}
		if p.Name != name {
			return invalid("policies cannot be renamed")
		}
		if err := p.check(); err != nil {
			return err
		}
		p.Created, p.Updated = old.Created, s.now()
		if err := putJSON(b, []byte(name), p); err != nil {
			return err
		}
		return checkBypasses(tx)
	})
	return p, err
}

// GetDatabasePolicy returns one policy.
func (s *Store) GetDatabasePolicy(name string) (DatabasePolicy, error) {
	var p DatabasePolicy
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		p, found, err = getJSON[DatabasePolicy](tx.Bucket(bDatabasePolicies), name)
		if err == nil && !found {
			err = notFound("policy", name)
		}
		return err
	})
	return p, err
}

// ListDatabasePolicies returns all policies sorted by name.
func (s *Store) ListDatabasePolicies() ([]DatabasePolicy, error) {
	var out []DatabasePolicy
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[DatabasePolicy](tx.Bucket(bDatabasePolicies))
		return err
	})
	return out, err
}

// DeleteDatabasePolicy removes a policy.
func (s *Store) DeleteDatabasePolicy(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bDatabasePolicies)
		if b.Get([]byte(name)) == nil {
			return notFound("policy", name)
		}
		return b.Delete([]byte(name))
	})
}
