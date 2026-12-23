package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

// policyRow is a policy in a list.
type policyRow struct{ store.DatabasePolicy }

// Closed reports whether the policy keeps agents out altogether.
func (p policyRow) Closed() bool { return p.Closes() }

func policyRows(list []store.DatabasePolicy) []policyRow {
	out := make([]policyRow, len(list))
	for i, p := range list {
		out[i] = policyRow{p}
	}
	return out
}

type policiesData struct {
	Policies []policyRow
	Areas    []tabItem
}

func (s *Server) policiesPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Owner.Store.ListDatabasePolicies()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.show(w, r, "policies", "Policies", "/databases",
		policiesData{Policies: policyRows(list), Areas: databaseAreas("/policies", s.runningJobs(r))}, http.StatusOK)
}

// policyForm is a policy as the owner filled it in.
type policyForm struct {
	New                   bool
	Policy                store.DatabasePolicy
	Pick                  pick
	Databases, DenyTables string
	Problems              []string
	NameError             string
}

// Has reports whether the policy denies an action.
func (f policyForm) Has(action string) bool { return slices.Contains(f.Policy.DenyActions, action) }

func formOfPolicy(p store.DatabasePolicy) policyForm {
	return policyForm{Policy: p, Databases: strings.Join(p.Databases, "\n"), DenyTables: strings.Join(p.DenyTables, "\n")}
}

func policyFromForm(r *http.Request) policyForm {
	_ = r.ParseForm()
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := policyForm{Databases: r.PostFormValue("databases"), DenyTables: r.PostFormValue("deny_tables")}
	f.Policy = store.DatabasePolicy{Name: get("name"), Description: get("description"), Servers: pickScope(r.PostForm, "server", "all_servers"),
		Databases: lines(f.Databases), DenyTables: lines(f.DenyTables), DenyActions: r.PostForm["action"]}
	if !f.Policy.Servers.Selects() {
		f.Problems = append(f.Problems, "Choose the database servers it is about: all of them, or some by tag or by name.")
	}
	return f
}

func (s *Server) showPolicy(w http.ResponseWriter, r *http.Request, f policyForm, code int) {
	var err error
	if f.Pick, err = s.pickServers(f.Policy.Servers); err != nil {
		s.fail(w, r, err)
		return
	}
	f.Pick.Yes, f.Pick.No = "Include", "Leave out"
	title := f.Policy.Name
	if f.New {
		title = "New policy"
	}
	s.show(w, r, "policy", title, "/databases", f, code)
}

func (s *Server) newPolicyPage(w http.ResponseWriter, r *http.Request) {
	s.showPolicy(w, r, policyForm{New: true}, http.StatusOK)
}

func (s *Server) policyPage(w http.ResponseWriter, r *http.Request) {
	p, err := s.cfg.Owner.Store.GetDatabasePolicy(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	s.showPolicy(w, r, formOfPolicy(p), http.StatusOK)
}

func (s *Server) createPolicy(w http.ResponseWriter, r *http.Request) {
	f := policyFromForm(r)
	f.New = true
	if !store.NameRe.MatchString(f.Policy.Name) {
		f.NameError = "A name is lowercase letters, digits, - and _, starting with a letter."
		f.Problems = append(f.Problems, f.NameError)
	}
	s.savePolicy(w, r, f, func() error {
		_, err := s.cfg.Owner.CreateDatabasePolicy(who(r), f.Policy)
		return err
	})
}

func (s *Server) updatePolicy(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, err := s.cfg.Owner.Store.GetDatabasePolicy(name); err != nil {
		s.storeError(w, r, err)
		return
	}
	f := policyFromForm(r)
	f.Policy.Name = name
	s.savePolicy(w, r, f, func() error {
		_, err := s.cfg.Owner.UpdateDatabasePolicy(who(r), name, func(p *store.DatabasePolicy) error {
			*p = f.Policy
			return nil
		})
		return err
	})
}

// savePolicy saves the form's policy, or shows the form again with why not.
func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request, f policyForm, save func() error) {
	code := http.StatusUnprocessableEntity
	if f.Problems == nil {
		err := save()
		if err == nil {
			redirectNotice(w, r, "/policies", "policy-saved")
			return
		}
		var ok bool
		if f.Problems, code, ok = refusal(err, "policy", f.Policy.Name); !ok {
			s.fail(w, r, err)
			return
		}
	}
	s.showPolicy(w, r, f, code)
}

func (s *Server) deletePolicy(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Owner.DeleteDatabasePolicy(who(r), r.PathValue("name")); err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, "/policies", "policy-deleted")
}
