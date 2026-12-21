package web

import (
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Limits on what a list's filter reads from the address.
const (
	maxFilterQ    = 200
	maxFilterTags = 20
)

// listFilter is what every list's filter has: words that must all appear,
// and tags that must all be on. Each list's filter embeds it and adds its
// own fields.
type listFilter struct {
	Q    string
	Tags []string
}

// listFilterOf reads the words (?q=, with spaces collapsed) and the tags
// (?tag=, each once) of a list's address.
func listFilterOf(q url.Values) listFilter {
	f := listFilter{Q: strings.Join(strings.Fields(q.Get("q")), " ")}
	if len(f.Q) > maxFilterQ {
		f.Q = f.Q[:maxFilterQ]
	}
	for _, t := range q["tag"] {
		if t = strings.TrimSpace(t); t != "" && !slices.Contains(f.Tags, t) && len(f.Tags) < maxFilterTags {
			f.Tags = append(f.Tags, t)
		}
	}
	return f
}

// put writes the filter into q, for links that keep it.
func (f listFilter) put(q url.Values) {
	if f.Q != "" {
		q.Set("q", f.Q)
	}
	for _, t := range f.Tags {
		q.Add("tag", t)
	}
}

// match reports whether something with tags, described by hay, passes:
// it has every tag, and every word is in one of hay.
func (f listFilter) match(tags []string, hay ...string) bool {
	for _, t := range f.Tags {
		if !slices.Contains(tags, t) {
			return false
		}
	}
	if f.Q == "" {
		return true
	}
	text := strings.ToLower(strings.Join(hay, "\n"))
	for _, w := range strings.Fields(strings.ToLower(f.Q)) {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}

// tagChips is a chip for each of a row's tags, linking to the list
// narrowed by it too; a tag already filtered on is marked on. link is the
// list's address with this part of its filter.
func (f listFilter) tagChips(tags []string, link func(listFilter) string) []chip {
	var out []chip
	for _, t := range tags {
		with := f
		on := slices.Contains(f.Tags, t)
		if !on {
			with.Tags = append(slices.Clone(f.Tags), t)
		}
		out = append(out, chip{Text: t, URL: link(with), On: on})
	}
	return out
}

// active is a chip for the words and each tag in force, each linking to
// the list without it.
func (f listFilter) active(link func(listFilter) string) []chip {
	var out []chip
	if f.Q != "" {
		without := f
		without.Q = ""
		out = append(out, chip{Text: "search: " + f.Q, URL: link(without)})
	}
	for _, t := range f.Tags {
		without := f
		without.Tags = slices.DeleteFunc(slices.Clone(f.Tags), func(s string) bool { return s == t })
		out = append(out, chip{Text: "tag: " + t, URL: link(without)})
	}
	return out
}

// dropChip is a chip for one more filter in force: link of the filter
// with change made, which takes that filter away.
func dropChip[F any](f F, text string, change func(*F), link func(F) string) chip {
	change(&f)
	return chip{Text: text, URL: link(f)}
}

// Filters is a list's filter bar, and the filters in force under it.
type Filters struct {
	// Base is the list's own address. Swap is the id of the part a change
	// replaces as it happens; without it the bar is a plain form that
	// waits for Filter. Label names the bar for a screen reader.
	Base, Swap, Label string
	// Search is the search field's placeholder, and SearchRule what it
	// matches; with no Search the bar has none.
	Search, SearchRule, Q string
	// TagOptions are the tags to offer, Tags the ones in force.
	TagOptions, Tags []string
	// Fields are the list's own filters, after the search and the tags.
	Fields []Field
	// Active are the filters in force, each a link to the list without it.
	Active []chip
}

// Filtered reports whether any filter is in force.
func (f Filters) Filtered() bool { return len(f.Active) > 0 }

// countText is a list's count: how many match, of how many, when a
// filter is in force.
func countText(filtered bool, matched, total int) string {
	if filtered {
		return strconv.Itoa(matched) + " of " + strconv.Itoa(total)
	}
	return strconv.Itoa(total)
}

// filterSelect is a select of a filter bar: Any (or blank), then options.
func filterSelect(name, label, blank, value string, options []option) Field {
	return Field{Kind: kindSelect, Name: name, Label: label, Blank: blank, Value: value, Options: options}
}

// filterCheck is a checkbox of a filter bar.
func filterCheck(name, label string, on bool) Field {
	return Field{Kind: kindCheck, Name: name, Label: label, Checked: on}
}

// optionsOf is a choice of each value, labeled by itself.
func optionsOf(values []string) []option {
	out := make([]option, len(values))
	for i, v := range values {
		out[i] = option{Value: v, Label: v}
	}
	return out
}

// Pager is the links between the pages of a long list: rows From to To
// of Of, and the previous and next pages, empty at either end.
type Pager struct {
	Label        string
	From, To, Of int
	Prev, Next   string
}

// chip is a tag or an active filter, as a link.
type chip struct {
	Text, URL string
	// On marks a tag the list is already filtered by.
	On bool
}
