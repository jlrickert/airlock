package access

import (
	"errors"
	"reflect"

	"github.com/jlrickert/airlock/internal/store"
)

// Database is a database a principal may use: the server it is on and its
// name there, and which of its tables they may take. Without a name it is
// the server alone.
type Database struct {
	Server store.DatabaseServer
	Name   string
	// Conn is the connection the server is reached through; empty when
	// airlockd connects to it itself.
	Conn store.Connection
	// Rules are the tables of the action asked for; for none, only
	// whether the principal is held to any. The owner is not: everything is
	// All.
	Rules store.TableRules
	// Access is all the principal may do with the database, for showing.
	Access store.DatabaseAccess
	// Held is true for an agent, whose rules must be asked, and false for
	// the owner.
	Held bool

	tok      *store.Token
	policies []store.DatabasePolicy
}

// Ref names the database.
func (d Database) Ref() store.DatabaseRef {
	return store.DatabaseRef{Server: d.Server.Name, Name: d.Name}
}

// On returns what the principal may do with another database on the
// server. An agent that may not see it gets no Actions.
func (d Database) On(name string) Database {
	d.Name = name
	if d.Held {
		d.Access = d.tok.DatabaseAccess(&d.Server, name, &d.Conn, d.policies)
		d.Rules = store.TableRules{All: !d.Access.Limited()}
	}
	return d
}

// Denied are the patterns of the tables policies keep from every agent.
func (d Database) Denied() []string {
	var out []string
	for _, p := range d.policies {
		if !p.Covers(&d.Server, d.Name) {
			continue
		}
		if p.Closes() {
			return []string{"*"}
		}
		out = append(out, p.DenyTables...)
	}
	return out
}

// same reports whether what a move that has begun relies on still stands:
// the server is where it was, and the same tables are allowed.
func (d Database) same(was *Database) bool {
	now, then := d.Server, was.Server
	return now.ID == then.ID && now.Connection == then.Connection && now.Engine == then.Engine &&
		now.Host == then.Host && now.Port == then.Port && now.TLS == then.TLS && now.CA == then.CA &&
		now.User == then.User && d.Name == was.Name &&
		reflect.DeepEqual(d.Rules, was.Rules)
}

// Database checks that p may do action with the database ref names now, as
// Allow does for a connection. A ref of a server alone asks to see which
// databases it has. The principal it returns is held to that: its Check
// fails once the token no longer allows it, or allows other tables, or the
// server is another.
func (a *Authority) Database(p Principal, ref store.DatabaseRef, action string) (Principal, Database, error) {
	act := Action{Database: ref, DBAction: action}
	held := p
	held.auth, held.act, held.was, held.db = a, act, nil, nil
	tok, err := a.stands(&held)
	if err != nil {
		return p, Database{}, err
	}
	db, err := a.database(&held, tok, act)
	if err != nil {
		return p, Database{}, err
	}
	held.db = &db
	return held, db, nil
}

// database is the check on a database: tok, the token p acts as, has a
// grant for it that no policy takes back, and no way around what is kept
// from it on the server.
func (a *Authority) database(p *Principal, tok *store.Token, act Action) (Database, error) {
	var none Database
	switch {
	case p.grant != nil:
		return none, refuse(ErrScope, "the grant is for something else")
	case tok == nil && p.Kind != KindOwner:
		return none, refuse(ErrScope, "only agent tokens and the owner use databases")
	}
	ref := act.Database
	d, err := a.Store.GetDatabaseServer(ref.Server)
	if errors.Is(err, store.ErrNotFound) {
		return none, refuse(ErrNoDest, "no such database server")
	}
	if err != nil {
		return none, err
	}
	conns, err := a.Store.ListConnections()
	if err != nil {
		return none, err
	}
	out := Database{Server: d, Name: ref.Name, Rules: store.TableRules{All: true}, tok: tok, Held: tok != nil}
	var there bool
	if out.Conn, there = d.Via(conns); !there {
		return none, refuse(ErrNoDest, "the database server's connection is gone")
	}
	if ref.Name != "" {
		if err := store.CheckDatabaseName(d.Engine, ref.Name); err != nil {
			return none, refuse(ErrNoDest, err.Error())
		}
	} else if act.DBAction != "" {
		return none, refuse(ErrNoDest, "no database named")
	}
	changes := act.DBAction == store.DBWrite || act.DBAction == store.DBCreate || act.DBAction == store.DBDrop
	if changes && d.ReadOnly {
		return none, refuse(ErrNoDest, "the database server is read-only")
	}
	if out.policies, err = a.Store.ListDatabasePolicies(); err != nil {
		return none, err
	}
	if tok == nil {
		return out, nil
	}
	// Saves refuse a token with a way around its rules. Ask again anyway:
	// this is the last check before data moves.
	for _, b := range tok.DatabaseBypasses(&d, conns, out.policies) {
		if b.Refused {
			return none, refuse(ErrScope, "token has a way around its rules: "+b.String())
		}
	}
	if ref.Name == "" {
		if !tok.ReachesDatabases(&d, &out.Conn) {
			return none, refuse(ErrScope, "token does not reach this database server")
		}
		return out, nil
	}
	out = out.On(ref.Name)
	if why := out.Access.Refuses(act.DBAction); why != "" {
		return none, refuse(ErrScope, why)
	}
	if act.DBAction != "" {
		out.Rules = out.Access.Actions[act.DBAction]
	}
	return out, nil
}
