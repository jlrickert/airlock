package owner

import (
	"errors"
	"slices"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// Database server and policy records: Subject is the server or the policy,
// Target the server's connection. What runs on databases records itself,
// in package database.
const (
	DatabaseServerCreate   = "database_server_create"
	DatabaseServerUpdate   = "database_server_update"
	DatabaseServerDelete   = "database_server_delete"
	DatabaseServerPassword = "database_server_password"
	DatabasePolicyCreate   = "database_policy_create"
	DatabasePolicyUpdate   = "database_policy_update"
	DatabasePolicyDelete   = "database_policy_delete"
)

var errNoDatabases = refuse(wire.CodeNotFound, "databases are not enabled on this gateway")

// NeedDatabases refuses when this gateway does not work on databases.
func (s *Service) NeedDatabases() error {
	if s.Databases == nil {
		return errNoDatabases
	}
	return nil
}

// CreateDatabaseServer records a database server, and its password when
// one is given.
func (s *Service) CreateDatabaseServer(who audit.Actor, d store.DatabaseServer, password []byte) (store.DatabaseServer, error) {
	// Nothing is saved when the password could not be.
	if len(password) > 0 {
		if _, err := s.Vault.Keyring(); err != nil {
			return d, err
		}
	}
	name := d.Name
	d, err := s.Store.CreateDatabaseServer(d)
	if err != nil {
		return d, err
	}
	if len(password) > 0 {
		k, err := s.Vault.Keyring()
		if err == nil {
			d, err = s.Store.SetDatabasePassword(name, password, k)
		}
		if err != nil {
			return d, errors.Join(err, s.Store.DeleteDatabaseServer(name))
		}
	}
	s.record(DatabaseServerCreate, who, d.Connection, d.Name, nil, "engine", d.Engine)
	return d, nil
}

// UpdateDatabaseServer applies fn to a server's record and saves it.
func (s *Service) UpdateDatabaseServer(who audit.Actor, name string, fn func(*store.DatabaseServer) error) (store.DatabaseServer, error) {
	d, err := s.Store.UpdateDatabaseServer(name, fn)
	if err != nil {
		return d, err
	}
	// Policies and grants go by tags.
	s.record(DatabaseServerUpdate, who, d.Connection, name, nil, "tags", d.Tags)
	return d, nil
}

// SetDatabasePassword replaces the password a server is logged in to
// with; an empty one removes it.
func (s *Service) SetDatabasePassword(who audit.Actor, name string, password []byte) (store.DatabaseServer, error) {
	k, err := s.Vault.Keyring()
	if err != nil {
		return store.DatabaseServer{}, err
	}
	d, err := s.Store.SetDatabasePassword(name, password, k)
	if err != nil {
		return d, err
	}
	s.record(DatabaseServerPassword, who, d.Connection, name, nil, "set", len(password) > 0)
	return d, nil
}

// DeleteDatabaseServer deletes a server's record and password. Its
// databases and their backups stay.
func (s *Service) DeleteDatabaseServer(who audit.Actor, name string) error {
	d, err := s.Store.GetDatabaseServer(name)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteDatabaseServer(name); err != nil {
		return err
	}
	s.record(DatabaseServerDelete, who, d.Connection, name, nil)
	return nil
}

// CreateDatabasePolicy adds a policy.
func (s *Service) CreateDatabasePolicy(who audit.Actor, p store.DatabasePolicy) (store.DatabasePolicy, error) {
	p, err := s.Store.CreateDatabasePolicy(p)
	if err == nil {
		s.record(DatabasePolicyCreate, who, "", p.Name, nil, policyAttrs("", p)...)
	}
	return p, err
}

// UpdateDatabasePolicy applies fn to a policy and saves it.
func (s *Service) UpdateDatabasePolicy(who audit.Actor, name string, fn func(*store.DatabasePolicy) error) (store.DatabasePolicy, error) {
	was, err := s.Store.GetDatabasePolicy(name)
	if err != nil {
		return was, err
	}
	p, err := s.Store.UpdateDatabasePolicy(name, fn)
	if err == nil {
		s.record(DatabasePolicyUpdate, who, "", name, nil, append(policyAttrs("", p), policyAttrs("was_", was)...)...)
	}
	return p, err
}

// DeleteDatabasePolicy removes a policy, which gives agents what it kept
// from them.
func (s *Service) DeleteDatabasePolicy(who audit.Actor, name string) error {
	was, err := s.Store.GetDatabasePolicy(name)
	if err == nil {
		err = s.Store.DeleteDatabasePolicy(name)
	}
	if err == nil {
		s.record(DatabasePolicyDelete, who, "", name, nil, policyAttrs("was_", was)...)
	}
	return err
}

func policyAttrs(prefix string, p store.DatabasePolicy) []any {
	return []any{prefix + "servers", p.Servers, prefix + "databases", p.Databases,
		prefix + "deny_tables", p.DenyTables, prefix + "deny_actions", p.DenyActions}
}

// DatabaseRules lists the policies about a database and the tokens that
// may use it, with the ways each may have around what is kept from it.
// Without a name it is about the server's databases together.
func (s *Service) DatabaseRules(ref store.DatabaseRef) (wire.DatabaseRules, error) {
	out := wire.DatabaseRules{Policies: []store.DatabasePolicy{}, Uses: []wire.DatabaseUse{}}
	d, err := s.Store.GetDatabaseServer(ref.Server)
	if err != nil {
		return out, err
	}
	if ref.Name != "" {
		if err := store.CheckDatabaseName(d.Engine, ref.Name); err != nil {
			return out, err
		}
	}
	policies, err := s.Store.ListDatabasePolicies()
	if err != nil {
		return out, err
	}
	for _, p := range policies {
		if p.OnServer(&d) && (ref.Name == "" || p.Covers(&d, ref.Name)) {
			out.Policies = append(out.Policies, p)
		}
	}
	conns, err := s.Store.ListConnections()
	if err != nil {
		return out, err
	}
	conn, ok := d.Via(conns)
	if !ok {
		return out, nil
	}
	tokens, err := s.Store.ListTokens()
	if err != nil {
		return out, err
	}
	for _, t := range tokens {
		if t.Expired(s.now()) || !t.ReachesDatabases(&d, &conn) {
			continue
		}
		use := wire.DatabaseUse{Token: t.Name}
		if ref.Name == "" {
			use.Offers, use.Limited = offers(t.DatabaseOffers(&d, &conn, policies)), t.KeptBack(&d, &conn, policies)
		} else {
			acc := t.DatabaseAccess(&d, ref.Name, &conn, policies)
			if !acc.Sees() {
				continue
			}
			use.Limited = acc.Limited()
			for _, a := range store.DBActions() {
				if _, ok := acc.Actions[a]; !ok {
					continue
				}
				if acc.Refuses(a) != "" {
					use.Refused = append(use.Refused, a)
				} else {
					use.Actions = append(use.Actions, a)
				}
			}
		}
		for _, b := range t.DatabaseBypasses(&d, conns, policies) {
			use.Around = append(use.Around, b.What+" on "+b.Connection)
		}
		out.Uses = append(out.Uses, use)
	}
	return out, nil
}

// offers says what the token may do with which databases of a server: one
// entry for the actions that go for the same names.
func offers(by map[string][]string) []wire.DatabaseOffer {
	var out []wire.DatabaseOffer
	for _, a := range store.DBActions() {
		names := by[a]
		if len(names) == 0 {
			continue
		}
		i := slices.IndexFunc(out, func(o wire.DatabaseOffer) bool { return slices.Equal(o.Databases, names) })
		if i < 0 {
			out = append(out, wire.DatabaseOffer{Actions: []string{a}, Databases: names})
		} else {
			out[i].Actions = append(out[i].Actions, a)
		}
	}
	return out
}
