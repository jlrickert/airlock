package database

import (
	"github.com/jlrickert/siphon"
	"github.com/jlrickert/siphon/engine"

	"github.com/jlrickert/airlock/internal/store"
)

// Why a table is kept back.
const (
	keptPolicy  = "denied by policy" // from every agent
	keptOutside = "not granted"      // by the token
)

// rules judge the tables of one action.
type rules struct {
	all                 bool
	allow, deny, policy siphon.Patterns
}

func compileRules(r store.TableRules) (rules, error) {
	out := rules{all: r.All}
	for _, l := range []struct {
		to       *siphon.Patterns
		patterns []string
	}{{&out.allow, r.Allow}, {&out.deny, r.Deny}, {&out.policy, r.Policy}} {
		var err error
		if *l.to, err = siphon.CompilePatterns(l.patterns); err != nil {
			return out, err
		}
	}
	return out, nil
}

// keeps says why the table is kept back, or "". Its rows are also those
// of the tables it is a partition or a child of, so a rule on one of them
// is a rule on it.
func (r rules) keeps(table engine.Object, parents []engine.Object) string {
	matches := func(p siphon.Patterns) bool {
		if _, ok := p.Match(table); ok {
			return true
		}
		for _, parent := range parents {
			if _, ok := p.Match(parent); ok {
				return true
			}
		}
		return false
	}
	switch {
	case matches(r.policy):
		return keptPolicy
	case matches(r.deny), !r.all && !matches(r.allow):
		return keptOutside
	}
	return ""
}
