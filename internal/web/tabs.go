package web

import (
	"net/http"
	"net/url"
	"strings"
)

// tabItem is one tab of a page that is split over several addresses.
type tabItem struct {
	Title, URL string
	Current    bool
	// Count is shown after the title when not zero; State is a short
	// badge such as "blocked" or "off".
	Count int
	State string
	// ID is the link's id, so a refreshed tab bar keeps the focus.
	ID string
}

// tabDef is one tab of a tabSet: the address segment it is at, and its
// title.
type tabDef struct{ Key, Title string }

// tabSet is the tabs of a page that is split over several addresses. The
// first tab is at Base itself, the others at Base/KEY; Base has {name}
// where the name of the thing shown goes, or is a fixed path.
type tabSet struct {
	Base string
	Tabs []tabDef
	// Post is the tab a POST belongs on, by the address segment after
	// Base ("" for Base itself, "*" for any), when that segment is no tab.
	// A POST not listed belongs on the first tab.
	Post map[string]string
}

// first is the key of the first tab.
func (ts tabSet) first() string { return ts.Tabs[0].Key }

// has reports whether key is one of the tabs.
func (ts tabSet) has(key string) bool {
	for _, t := range ts.Tabs {
		if t.Key == key {
			return true
		}
	}
	return false
}

// key is k when it is one of the tabs, and the first tab otherwise.
func (ts tabSet) key(k string) string {
	if ts.has(k) {
		return k
	}
	return ts.first()
}

// of is the tab a request belongs on: the segment after Base in its route
// pattern, its tab path value or ?tab=, or for a POST the tab Post names.
func (ts tabSet) of(r *http.Request) string {
	_, p, _ := strings.Cut(r.Pattern, " ")
	seg := ""
	if rest, ok := strings.CutPrefix(p, ts.Base); ok && (rest == "" || rest[0] == '/') {
		seg, _, _ = strings.Cut(strings.TrimPrefix(rest, "/"), "/")
		if ts.has(seg) {
			return seg
		}
	}
	for _, k := range []string{r.PathValue("tab"), r.URL.Query().Get("tab")} {
		if ts.has(k) {
			return k
		}
	}
	if r.Method == http.MethodPost {
		if k, ok := ts.Post[seg]; ok {
			return k
		}
		if k, ok := ts.Post["*"]; ok {
			return k
		}
	}
	return ts.first()
}

// url is the address of tab key of the thing called name; an unknown key
// is the first tab.
func (ts tabSet) url(name, key string) string {
	u := strings.Replace(ts.Base, "{name}", url.PathEscape(name), 1)
	if k := ts.key(key); k != ts.first() {
		u += "/" + k
	}
	return u
}

// items are the tab links of the thing called name, with current marked.
// edit, when not nil, sets a tab's count or state, or leaves the tab out
// by answering false.
func (ts tabSet) items(name, current string, edit func(key string, t *tabItem) bool) []tabItem {
	current = ts.key(current)
	out := make([]tabItem, 0, len(ts.Tabs))
	for _, d := range ts.Tabs {
		t := tabItem{Title: d.Title, URL: ts.url(name, d.Key), Current: d.Key == current, ID: "tab-" + d.Key}
		if edit != nil && !edit(d.Key, &t) {
			continue
		}
		out = append(out, t)
	}
	return out
}
