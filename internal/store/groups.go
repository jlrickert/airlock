package store

import (
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/builtin"
)

// Group is a set of scripts and built-in tools assigned to connections.
type Group struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Scripts     []string  `json:"scripts"`
	Builtins    []string  `json:"builtins"`
	Created     time.Time `json:"created"`
	Updated     time.Time `json:"updated"`
}

func containsStr(list []string, s string) bool { return slices.Contains(list, s) }

func normalizeList(list []string) []string {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

func checkGroup(tx *bolt.Tx, g *Group) error {
	if err := checkName("group", g.Name); err != nil {
		return err
	}
	g.Scripts = normalizeList(g.Scripts)
	g.Builtins = normalizeList(g.Builtins)
	if g.Scripts == nil {
		g.Scripts = []string{}
	}
	if g.Builtins == nil {
		g.Builtins = []string{}
	}
	scripts := tx.Bucket(bScripts)
	for _, sc := range g.Scripts {
		if scripts.Get([]byte(sc)) == nil {
			return notFound("script", sc)
		}
	}
	for _, b := range g.Builtins {
		if _, ok := builtin.Get(b); !ok {
			return notFound("built-in tool", b)
		}
	}
	return nil
}

// CreateGroup adds a group.
func (s *Store) CreateGroup(g Group) (Group, error) {
	err := s.update(func(tx *bolt.Tx) error {
		groups := tx.Bucket(bGroups)
		if groups.Get([]byte(g.Name)) != nil {
			return exists("group", g.Name)
		}
		if err := checkGroup(tx, &g); err != nil {
			return err
		}
		g.Created = s.now()
		g.Updated = g.Created
		return putJSON(groups, []byte(g.Name), g)
	})
	return g, err
}

// UpdateGroup applies fn to a group and saves it.
func (s *Store) UpdateGroup(name string, fn func(*Group) error) (Group, error) {
	var g Group
	err := s.update(func(tx *bolt.Tx) error {
		groups := tx.Bucket(bGroups)
		var found bool
		var err error
		g, found, err = getJSON[Group](groups, name)
		if err != nil {
			return err
		}
		if !found {
			return notFound("group", name)
		}
		if err := fn(&g); err != nil {
			return err
		}
		if g.Name != name {
			return invalid("groups cannot be renamed")
		}
		if err := checkGroup(tx, &g); err != nil {
			return err
		}
		g.Updated = s.now()
		return putJSON(groups, []byte(name), g)
	})
	return g, err
}

// GetGroup returns one group.
func (s *Store) GetGroup(name string) (Group, error) {
	var g Group
	err := s.db.View(func(tx *bolt.Tx) error {
		var found bool
		var err error
		g, found, err = getJSON[Group](tx.Bucket(bGroups), name)
		if err == nil && !found {
			err = notFound("group", name)
		}
		return err
	})
	return g, err
}

// ListGroups returns all groups sorted by name.
func (s *Store) ListGroups() ([]Group, error) {
	var out []Group
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		out, err = listJSON[Group](tx.Bucket(bGroups))
		return err
	})
	return out, err
}

// DeleteGroup removes a group. It refuses while a connection uses it.
func (s *Store) DeleteGroup(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		groups := tx.Bucket(bGroups)
		if groups.Get([]byte(name)) == nil {
			return notFound("group", name)
		}
		conns, err := listJSON[Connection](tx.Bucket(bConnections))
		if err != nil {
			return err
		}
		var users []string
		for _, c := range conns {
			if containsStr(c.Groups, name) {
				users = append(users, c.Name)
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("group %q is used by connections %v: %w", name, users, ErrInUse)
		}
		return groups.Delete([]byte(name))
	})
}
