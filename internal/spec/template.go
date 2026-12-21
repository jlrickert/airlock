package spec

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// placeholderRe finds {name} and {name...} inside an argument template.
var placeholderRe = regexp.MustCompile(`\{([a-z][a-z0-9_]{0,63})(\.\.\.)?\}`)

type element struct {
	// whole is set when the element is exactly one placeholder.
	whole  string
	spread bool
	// refs are the placeholders embedded in a longer element.
	refs []string
	raw  string
}

func parseElement(raw string) element {
	m := placeholderRe.FindAllStringSubmatchIndex(raw, -1)
	if len(m) == 1 && m[0][0] == 0 && m[0][1] == len(raw) {
		return element{whole: raw[m[0][2]:m[0][3]], spread: m[0][4] >= 0, raw: raw}
	}
	e := element{raw: raw}
	for _, loc := range m {
		e.refs = append(e.refs, raw[loc[2]:loc[3]])
	}
	return e
}

func isRequired(s *Schema, name string) bool { return slices.Contains(s.Required, name) }

func checkTemplate(where string, args []string, s *Schema, p *Problems) {
	for i, raw := range args {
		if strings.ContainsRune(raw, 0) {
			p.add("%s[%d]: must not contain NUL", where, i)
		}
		if strings.Contains(raw, "{script}") {
			p.add("%s[%d]: {script} belongs in the interpreter", where, i)
			continue
		}
		e := parseElement(raw)
		if e.whole != "" {
			prop, ok := s.Properties[e.whole]
			if !ok || prop == nil {
				p.add("%s[%d]: {%s} is not a parameter", where, i, e.whole)
				continue
			}
			if e.spread && prop.Type != KindArray {
				p.add("%s[%d]: {%s...} needs an array parameter", where, i, e.whole)
			}
			if !e.spread && prop.Type == KindArray {
				p.add("%s[%d]: array {%s} must be spread as {%s...}", where, i, e.whole, e.whole)
			}
			continue
		}
		for _, ref := range e.refs {
			prop, ok := s.Properties[ref]
			if !ok || prop == nil {
				p.add("%s[%d]: {%s} is not a parameter", where, i, ref)
				continue
			}
			if prop.Type == KindArray {
				p.add("%s[%d]: array {%s} must be a whole argument", where, i, ref)
			}
			if !isRequired(s, ref) && len(prop.Default) == 0 {
				p.add("%s[%d]: {%s} inside a longer argument must be required or have a default", where, i, ref)
			}
		}
		if strings.Contains(placeholderRe.ReplaceAllString(raw, ""), "...}") {
			p.add("%s[%d]: {name...} must be an argument of its own", where, i)
		}
	}
}

// Expand turns an argument template into the argument list. Each scalar
// value becomes exactly one argument (or part of exactly one argument); an
// array spreads into one argument per item. Nothing is ever split or joined
// by a shell.
func Expand(args []string, vals Values) ([]string, error) {
	out := make([]string, 0, len(args))
	for _, raw := range args {
		e := parseElement(raw)
		if e.whole != "" {
			v, ok := vals[e.whole]
			if !ok {
				continue // absent optional parameter: drop the element
			}
			if e.spread {
				if v.Kind != KindArray {
					return nil, fmt.Errorf("{%s...} is not an array", e.whole)
				}
				out = append(out, v.List...)
				continue
			}
			if !v.Scalar() {
				return nil, fmt.Errorf("{%s} is an array", e.whole)
			}
			out = append(out, v.Text())
			continue
		}
		var missing error
		s := placeholderRe.ReplaceAllStringFunc(raw, func(m string) string {
			name := placeholderRe.FindStringSubmatch(m)[1]
			v, ok := vals[name]
			if !ok || !v.Scalar() {
				missing = fmt.Errorf("{%s} has no value", name)
				return ""
			}
			return v.Text()
		})
		if missing != nil {
			return nil, missing
		}
		out = append(out, s)
	}
	return out, nil
}

// BaseEnv is the environment every script starts from.
var BaseEnv = []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8"}

// BuildEnv returns the script's whole environment, sorted: the base
// variables and HOME, the tool's constant env, target variables as
// AIRLOCK_VAR_*, scalar parameters as AIRLOCK_PARAM_*, every parameter as
// JSON in AIRLOCK_PARAMS, and AIRLOCK_DRY_RUN=1 on a dry run.
func BuildEnv(home string, toolEnv, dryEnv, vars, secrets map[string]string, vals Values, dryRun bool) ([]string, error) {
	m := map[string]string{}
	for _, kv := range BaseEnv {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	m["HOME"] = home
	maps.Copy(m, toolEnv)
	if dryRun {
		maps.Copy(m, dryEnv)
		m["AIRLOCK_DRY_RUN"] = "1"
	}
	for k, v := range vars {
		if !VarNameRe.MatchString(k) {
			return nil, fmt.Errorf("invalid variable name %q", k)
		}
		m["AIRLOCK_VAR_"+k] = v
	}
	for k, v := range secrets {
		if !VarNameRe.MatchString(k) {
			return nil, fmt.Errorf("invalid secret name %q", k)
		}
		m["AIRLOCK_SECRET_"+k] = v
	}
	for k, v := range vals {
		if v.Scalar() {
			m["AIRLOCK_PARAM_"+strings.ToUpper(k)] = v.Text()
		}
	}
	js, err := json.Marshal(vals)
	if err != nil {
		return nil, err
	}
	m["AIRLOCK_PARAMS"] = string(js)
	env := make([]string, 0, len(m))
	for k, v := range m {
		if strings.ContainsRune(v, 0) {
			return nil, fmt.Errorf("variable %s contains NUL", k)
		}
		env = append(env, k+"="+v)
	}
	sort.Strings(env)
	return env, nil
}
