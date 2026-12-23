package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"

	"github.com/jlrickert/airlock/internal/store"
)

// A token's Databases tab: the grants it has, and a form to add one.

// grantForm is a new grant as the owner filled it in.
type grantForm struct {
	Grant              store.DatabaseGrant
	Pick               pick
	Databases          string
	Tables, DenyTables string
	Problems           []string
}

// Has reports whether the form's grant gives an action.
func (f grantForm) Has(action string) bool { return slices.Contains(f.Grant.Actions, action) }

// grantRow is one grant of a token.
type grantRow struct {
	store.DatabaseGrant
	// ID names its dialog, and Key is the grant itself, so that removing
	// one never takes away another that has its place by then.
	ID  int
	Key string
}

func grantRows(grants []store.DatabaseGrant) []grantRow {
	out := make([]grantRow, len(grants))
	for i, g := range grants {
		out[i] = grantRow{DatabaseGrant: g, ID: i + 1, Key: grantKey(g)}
	}
	return out
}

func grantKey(g store.DatabaseGrant) string {
	b, _ := json.Marshal(g)
	return string(b)
}

// pickServers offers the database servers there are, and their tags.
func (s *Server) pickServers(sc store.Scope) (pick, error) {
	p := pick{Key: "server", All: sc.All, AllName: "all_servers", Noun: "database servers"}
	servers, err := s.cfg.Owner.Store.ListDatabaseServers()
	if err != nil {
		return p, err
	}
	count := map[string]int{}
	for _, d := range servers {
		p.Names = append(p.Names, pickRow{Value: d.Name, Description: d.Description, Tags: d.Tags,
			State: stateOf(d.Name, sc.Names, sc.DenyNames)})
		for _, t := range d.Tags {
			if count[t]++; count[t] == 1 {
				p.Tags = append(p.Tags, pickRow{Value: t, State: stateOf(t, sc.Tags, sc.DenyTags)})
			}
		}
	}
	for i := range p.Tags {
		p.Tags[i].Count = count[p.Tags[i].Value]
	}
	p.Tags = keepMissing(p.Tags, sc.Tags, sc.DenyTags, "(no database server has it)")
	p.Names = keepMissing(p.Names, sc.Names, sc.DenyNames, "(no such database server)")
	p.settle()
	return p, nil
}

// grantUses works out what a token may do now, server by server.
func (s *Server) grantUses(name string) ([]useRow, error) {
	servers, err := s.cfg.Owner.Store.ListDatabaseServers()
	if err != nil {
		return nil, err
	}
	var out []useRow
	for _, d := range servers {
		rules, err := s.cfg.Owner.DatabaseRules(store.DatabaseRef{Server: d.Name})
		if err != nil {
			return nil, err
		}
		for _, u := range rules.Uses {
			if u.Token == name {
				row := useRowOf(u)
				row.Name, row.URL = d.Name, dbserverTabs.url(d.Name, "about")
				out = append(out, row)
			}
		}
	}
	return out, nil
}

// errGrantGone means a grant to remove is not there any more.
var errGrantGone = errors.New("the grant is gone")

// editGrants changes an agent token's grants and nothing else of it.
func (s *Server) editGrants(r *http.Request, edit func([]store.DatabaseGrant) ([]store.DatabaseGrant, error)) (store.Token, error) {
	t, err := s.cfg.Owner.Store.GetToken(r.PathValue("name"))
	if err != nil {
		return t, err
	}
	if t.Databases, err = edit(slices.Clone(t.Databases)); err != nil {
		return t, err
	}
	return s.cfg.Owner.UpdateToken(who(r), t.Name, t)
}

func (s *Server) addGrant(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := grantForm{Databases: r.PostFormValue("databases"), Tables: r.PostFormValue("tables"), DenyTables: r.PostFormValue("deny_tables")}
	f.Grant = store.DatabaseGrant{Servers: pickScope(r.PostForm, "server", "all_servers"), Databases: lines(f.Databases), Actions: r.PostForm["action"],
		Tables: lines(f.Tables), DenyTables: lines(f.DenyTables)}
	t, err := s.cfg.Owner.Store.GetToken(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	code := http.StatusUnprocessableEntity
	if !f.Grant.Servers.Selects() {
		f.Problems = append(f.Problems, "Choose the database servers: all of them, or some by tag or by name.")
	}
	if len(f.Grant.Actions) == 0 {
		f.Problems = append(f.Problems, "Choose what the token may do with the databases.")
	}
	if f.Problems == nil {
		_, err := s.editGrants(r, func(l []store.DatabaseGrant) ([]store.DatabaseGrant, error) { return append(l, f.Grant), nil })
		if err == nil {
			redirectNotice(w, r, tokenTabs.url(t.Name, "databases"), "database-granted")
			return
		}
		var ok bool
		if f.Problems, code, ok = refusal(err, "token", t.Name); !ok {
			s.fail(w, r, err)
			return
		}
	}
	s.renderToken(w, r, tokenForm{Token: t, GrantForm: f}, keepExpiry, code)
}

// removeGrant takes a grant back. Like revoking it only takes away, so it
// needs no fresh sign-in.
func (s *Server) removeGrant(w http.ResponseWriter, r *http.Request) {
	key := r.PostFormValue("grant")
	_, err := s.editGrants(r, func(l []store.DatabaseGrant) ([]store.DatabaseGrant, error) {
		i := slices.IndexFunc(l, func(g store.DatabaseGrant) bool { return grantKey(g) == key })
		if i < 0 {
			return nil, errGrantGone
		}
		return slices.Delete(l, i, i+1), nil
	})
	back := "/tokens/" + url.PathEscape(r.PathValue("name")) + "/databases"
	switch {
	case errors.Is(err, errGrantGone):
		redirectNotice(w, r, back, "database-grant-gone")
	case err != nil:
		s.storeError(w, r, err)
	default:
		redirectNotice(w, r, back, "database-ungranted")
	}
}
