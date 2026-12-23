package web

import (
	"cmp"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

// pick is a chooser of a token's connections, tools or database servers:
// all of them, and by tag and by name, each row allowed, denied or
// neither. Deny always wins.
type pick struct {
	// Key prefixes the rows' field names: conn, tool or server.
	Key string
	// AllName is the field of the All switch.
	AllName string
	// Noun is what is picked, plural.
	Noun string
	All  bool
	// Yes and No are the choices' words, where Allow and Deny are not.
	Yes, No string
	Tags    []pickRow
	Names   []pickRow
	// Total is how many tags and names there are; Chosen how many of
	// them are allowed or denied.
	Total, Chosen int
}

// One is what is picked, singular.
func (p pick) One() string { return strings.TrimSuffix(p.Noun, "s") }

// Allow and Deny are the words of the two choices.
func (p pick) Allow() string { return cmp.Or(p.Yes, "Allow") }
func (p pick) Deny() string  { return cmp.Or(p.No, "Deny") }

// TagHint says how what is picked gets its tags.
func (p pick) TagHint() string {
	if p.Key == "tool" {
		return "Tag scripts with `\"tags\"` in their definition."
	}
	return "Tag " + p.Noun + " on their Settings tab."
}

// settle puts the chosen rows first, keeping the order within each part,
// and counts them, so a long list opens on what the token has.
func (p *pick) settle() {
	for _, rows := range [][]pickRow{p.Tags, p.Names} {
		slices.SortStableFunc(rows, func(a, b pickRow) int {
			switch {
			case a.State != "" && b.State == "":
				return -1
			case a.State == "" && b.State != "":
				return 1
			}
			return 0
		})
		for _, r := range rows {
			if r.State != "" {
				p.Chosen++
			}
		}
		p.Total += len(rows)
	}
}

// pickRow is one tag or name to allow or deny.
type pickRow struct {
	Value       string
	Description string
	// Tags are a name's tags; Count is how many carry a tag.
	Tags  []string
	Count int
	// Auto marks a tag airlock sets itself.
	Auto            bool
	Writes, Builtin bool
	// Missing marks a tag or name the token has that nothing carries now.
	Missing bool
	// State is "", allow or deny.
	State string
}

// Search is the text the search box matches the row against.
func (r pickRow) Search() string {
	return strings.Join(append([]string{r.Value, r.Description}, r.Tags...), " ")
}

func stateOf(v string, allow, deny []string) string {
	switch {
	case slices.Contains(deny, v):
		return "deny"
	case slices.Contains(allow, v):
		return "allow"
	}
	return ""
}

// keepMissing adds a row for each value the token allows or denies that
// is not among the rows.
func keepMissing(rows []pickRow, allow, deny []string, note string) []pickRow {
	for _, v := range append(slices.Clone(allow), deny...) {
		if !slices.ContainsFunc(rows, func(r pickRow) bool { return r.Value == v }) {
			rows = append(rows, pickRow{Value: v, Description: note, Missing: true, State: stateOf(v, allow, deny)})
		}
	}
	return rows
}

// pickScope reads one chooser from the form: the field allName for
// "all", and rows named KEY-tag:TAG and KEY:NAME, valued allow or deny.
// With all on, only what is denied counts.
func pickScope(form url.Values, key, allName string) store.Scope {
	sc := store.Scope{All: form.Get(allName) != ""}
	for k := range form {
		v := form.Get(k)
		if v != "allow" && v != "deny" {
			continue
		}
		if tag, ok := strings.CutPrefix(k, key+"-tag:"); ok {
			if v == "allow" {
				sc.Tags = append(sc.Tags, tag)
			} else {
				sc.DenyTags = append(sc.DenyTags, tag)
			}
		} else if name, ok := strings.CutPrefix(k, key+":"); ok {
			if v == "allow" {
				sc.Names = append(sc.Names, name)
			} else {
				sc.DenyNames = append(sc.DenyNames, name)
			}
		}
	}
	if sc.All {
		sc.Tags, sc.Names = nil, nil
	}
	for _, l := range [][]string{sc.Tags, sc.DenyTags, sc.Names, sc.DenyNames} {
		slices.Sort(l)
	}
	return sc
}

// scopeFromForm reads the token form's two choosers.
func scopeFromForm(form url.Values) store.Token {
	var t store.Token
	t.Connections = pickScope(form, "conn", "all_connections")
	t.Tools = pickScope(form, "tool", "all_tools")
	return t
}

// reach is what a token's choices pick now, and what deny takes away.
type reach struct {
	Conns, DeniedConns []reachItem
	Tools, DeniedTools []reachItem
	// Error says why it could not be worked out.
	Error string
}

// reachHead is how many names each list of a reach shows before the rest
// go behind a disclosure.
const reachHead = 10

// reachList is one list of a reach as the page shows it: a count, the
// first few names, and the rest.
type reachList struct {
	Label       string
	Items, More []reachItem
	// Always shows the list even when it is empty.
	Always bool
}

// Count is how many names the list has in all.
func (l reachList) Count() int { return len(l.Items) + len(l.More) }

// Lists is the reach as the page shows it: connections, then the ones
// denied, then tools and the ones denied, each cut after reachHead names.
func (r reach) Lists() []reachList {
	cut := func(label string, items []reachItem, always bool) reachList {
		l := reachList{Label: label, Items: items, Always: always}
		if len(items) > reachHead {
			l.Items, l.More = items[:reachHead], items[reachHead:]
		}
		return l
	}
	return []reachList{
		cut("Connections", r.Conns, true),
		cut("Denied", r.DeniedConns, false),
		cut("Tools", r.Tools, true),
		cut("Denied", r.DeniedTools, false),
	}
}

type reachItem struct {
	Name, Why string
	// Writes marks a tool that writes.
	Writes bool
}

// reachOf works out what the token reaches: the connections, and the
// tools it may call on them, each with why. Tools are counted whatever
// connection they run on; built-ins run only where there are roots and a
// runner.
func (s *Server) reachOf(t store.Token) reach {
	var out reach
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		out.Error = "The connections cannot be listed now."
		return out
	}
	for _, c := range conns {
		why := t.ConnectionReason(&c)
		switch {
		case store.Allowed(why):
			out.Conns = append(out.Conns, reachItem{Name: c.Name, Why: reasonText(why)})
		case why != "":
			out.DeniedConns = append(out.DeniedConns, reachItem{Name: c.Name, Why: reasonText(why)})
		}
	}
	tools, err := s.allTools()
	if err != nil {
		out.Error = "The tools cannot be listed now."
		return out
	}
	for _, tl := range tools {
		if tl.Stream {
			continue
		}
		why := t.ToolReason(tl.Name, tl.Tags)
		switch {
		case store.Allowed(why):
			out.Tools = append(out.Tools, reachItem{Name: tl.Name, Why: reasonText(why), Writes: tl.Writes})
		case why != "":
			out.DeniedTools = append(out.DeniedTools, reachItem{Name: tl.Name, Why: reasonText(why), Writes: tl.Writes})
		}
	}
	return out
}

// tokenReach answers the token form as it changes: what its choices
// reach now.
func (s *Server) tokenReach(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	s.renderFragment(w, "token", "reach", s.reachOf(scopeFromForm(r.PostForm)), http.StatusOK)
}
