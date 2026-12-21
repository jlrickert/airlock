package web

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/jlrickert/airlock/internal/store"
)

type connRow struct {
	store.Connection
	Blocked bool
	// Chips are the tags, each a link to the list filtered by it too.
	Chips []chip
}

// connPageSize is how many connections one page of the list shows.
const connPageSize = 100

// connFilter is what the list is narrowed by, from the query.
type connFilter struct {
	// Q is words that must all appear in the name, description, host,
	// user or tags; Tags must all be on a connection.
	listFilter
	// Runner is a runner mode; State is ready or blocked.
	Runner, State string
	// Tunnels keeps connections that have tunnel ports, and Shell those
	// that allow shells.
	Tunnels, Shell bool
}

func connFilterOf(q url.Values) connFilter {
	f := connFilter{listFilter: listFilterOf(q), Shell: q.Get("shell") != "", Tunnels: q.Get("tunnels") != ""}
	switch r := q.Get("runner"); r {
	case store.RunnerKept, store.RunnerEphemeral, store.RunnerNone:
		f.Runner = r
	}
	if st := q.Get("state"); st == "ready" || st == "blocked" {
		f.State = st
	}
	return f
}

// values is the filter as a query, for links that keep it.
func (f connFilter) values() url.Values {
	q := url.Values{}
	set := func(k, v string) {
		if v != "" {
			q.Set(k, v)
		}
	}
	f.put(q)
	set("runner", f.Runner)
	set("state", f.State)
	if f.Shell {
		q.Set("shell", "1")
	}
	if f.Tunnels {
		q.Set("tunnels", "1")
	}
	return q
}

func (f connFilter) any() bool { return len(f.values()) > 0 }

// listURL is the list's address for a query.
func listURL(q url.Values) string {
	if len(q) == 0 {
		return "/connections"
	}
	return "/connections?" + q.Encode()
}

// matches reports whether c passes the filter.
func (f connFilter) matches(c store.Connection, blocked bool) bool {
	if f.Runner != "" && c.RunnerMode != f.Runner ||
		f.State == "blocked" && !blocked || f.State == "ready" && blocked ||
		f.Shell && !c.AllowShell || f.Tunnels && !c.HasTunnels() {
		return false
	}
	return f.match(c.Tags, append([]string{c.Name, c.Description, c.Host, c.User}, c.Tags...)...)
}

// url is the list's address with this filter.
func (f connFilter) url() string { return listURL(f.values()) }

// with is f with lf as its words and tags, for a link.
func (f connFilter) with(lf listFilter) string {
	f.listFilter = lf
	return f.url()
}

type connectionsData struct {
	Connections []connRow
	// Total is every connection; Matched those that pass the filter;
	// From and To the rows on this page, counted from 1.
	Total, Matched, From, To int
	Filter                   connFilter
	Filtered                 bool
	// Active are the filters in force, each a link that drops it.
	Active []chip
	// TagOptions fill the form's choices from what the connections
	// actually use.
	TagOptions []string
	// Prev and Next are the neighbouring pages, empty at either end.
	Prev, Next string
}

// Bar is the list's filter bar.
func (d connectionsData) Bar() Filters {
	f := d.Filter
	return Filters{Base: "/connections", Swap: "results", Label: "Filter connections",
		Search: "name, description, host, user or tag", SearchRule: "Every word must match the name, description, host, user or a tag",
		Q: f.Q, TagOptions: d.TagOptions, Tags: f.Tags, Active: d.Active,
		Fields: []Field{
			filterSelect("runner", "Runner", "Any", f.Runner, optionsOf([]string{"kept", "ephemeral", "none"})),
			filterSelect("state", "State", "Any", f.State, optionsOf([]string{"ready", "blocked"})),
			filterCheck("shell", "Allows shells", f.Shell),
			filterCheck("tunnels", "Has tunnel ports", f.Tunnels),
		}}
}

// Count is how many connections there are, of how many when filtered.
func (d connectionsData) Count() string { return countText(d.Filtered, d.Matched, d.Total) }

// Pager is the list's pages.
func (d connectionsData) Pager() Pager {
	return Pager{Label: "Pages of connections", From: d.From, To: d.To, Of: d.Matched, Prev: d.Prev, Next: d.Next}
}

// HasTunnels reports whether the row's connection has tunnel ports or
// services.
func (r connRow) HasTunnels() bool { return r.Connection.HasTunnels() }

// blocks maps each blocked connection to its breaker.
func (s *Server) blocks() (map[string]store.Breaker, error) {
	bs, err := s.cfg.Owner.Store.ListBreakers()
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	m := map[string]store.Breaker{}
	for _, b := range bs {
		if b.Open(now) {
			m[b.Connection] = b
		}
	}
	return m, nil
}

func (s *Server) connectionsPage(w http.ResponseWriter, r *http.Request) {
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	blocked, err := s.blocks()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	f := connFilterOf(r.URL.Query())
	d := connectionsData{Total: len(conns), Filter: f, Filtered: f.any()}
	tags := map[string]bool{}
	var matched []connRow
	for _, c := range conns {
		for _, t := range c.Tags {
			tags[t] = true
		}
		_, b := blocked[c.Name]
		if f.matches(c, b) {
			matched = append(matched, connRow{Connection: c, Blocked: b})
		}
	}
	d.TagOptions = slices.Sorted(maps.Keys(tags))
	if len(d.TagOptions) > 500 {
		d.TagOptions = d.TagOptions[:500]
	}
	d.Matched = len(matched)

	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	pages := max(1, (len(matched)+connPageSize-1)/connPageSize)
	page = min(max(page, 1), pages)
	start := (page - 1) * connPageSize
	d.Connections = matched[start:min(start+connPageSize, len(matched))]
	if len(d.Connections) > 0 {
		d.From, d.To = start+1, start+len(d.Connections)
	}
	pageURL := func(n int) string {
		q := f.values()
		if n > 1 {
			q.Set("page", strconv.Itoa(n))
		}
		return listURL(q)
	}
	if page > 1 {
		d.Prev = pageURL(page - 1)
	}
	if page < pages {
		d.Next = pageURL(page + 1)
	}

	// Each tag of a row links to the list narrowed by it as well; each
	// active filter links to the list without it.
	for i := range d.Connections {
		d.Connections[i].Chips = f.tagChips(d.Connections[i].Tags, f.with)
	}
	d.Active = f.active(f.with)
	link := func(x connFilter) string { return x.url() }
	if f.Runner != "" {
		d.Active = append(d.Active, dropChip(f, "runner: "+f.Runner, func(x *connFilter) { x.Runner = "" }, link))
	}
	if f.State != "" {
		d.Active = append(d.Active, dropChip(f, f.State, func(x *connFilter) { x.State = "" }, link))
	}
	if f.Shell {
		d.Active = append(d.Active, dropChip(f, "allows shells", func(x *connFilter) { x.Shell = false }, link))
	}
	if f.Tunnels {
		d.Active = append(d.Active, dropChip(f, "has tunnel ports", func(x *connFilter) { x.Tunnels = false }, link))
	}

	s.show(w, r, "connections", "Connections", "/connections", d, http.StatusOK)
}
