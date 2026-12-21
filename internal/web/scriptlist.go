package web

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// toolRow is one script or built-in tool in a list.
type toolRow struct {
	Name, Type, Description string
	Builtin                 bool
	Writes, Fanout, Stream  bool
	Current, Latest         int
	Updated                 time.Time
	// Tags are the tool's tags, airlock's own included; Own are the ones
	// the owner set.
	Tags, Own []string
	Chips     []chip
	// Why and Targets are set on a token's Tools tab: why it may call the
	// tool, and on which connections.
	Why     string
	Targets []string
	// NoPage marks a tool with no page of its own (run_command).
	NoPage bool
	// Run is the address that runs it on a connection's Tools tab.
	Run string
}

// URL is the tool's own page.
func (t toolRow) URL() string {
	if t.NoPage {
		return ""
	}
	if t.Builtin {
		return "/builtins/" + url.PathEscape(t.Name)
	}
	return "/scripts/" + url.PathEscape(t.Name)
}

// allTools lists every script and built-in, sorted by name.
func (s *Server) allTools() ([]toolRow, error) {
	cur, err := s.cfg.Owner.Store.CurrentScripts()
	if err != nil {
		return nil, err
	}
	list, err := s.cfg.Owner.Store.ListScripts()
	if err != nil {
		return nil, err
	}
	out := make([]toolRow, 0, len(list)+len(builtin.Names()))
	for _, sc := range list {
		def := cur[sc.Name].Definition
		out = append(out, toolRow{Name: sc.Name, Type: def.Type, Description: def.Description,
			Writes: def.Writes, Fanout: def.Fanout, Stream: def.Stream, Current: sc.Current, Latest: sc.Latest,
			Updated: sc.Updated, Tags: def.ToolTags(), Own: def.Tags})
	}
	for _, n := range builtin.Names() {
		bt, _ := builtin.Get(n)
		out = append(out, toolRow{Name: n, Type: "built-in", Description: bt.Description, Builtin: true, Fanout: true,
			Tags: builtin.Tags(), Own: ownTags(builtin.Tags())})
	}
	slices.SortFunc(out, func(a, b toolRow) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// scriptFilter is what the Scripts list is narrowed by, from the query.
type scriptFilter struct {
	listFilter
	Type string
	// Kind is script (a tool), stream or builtin.
	Kind   string
	Writes bool
	// Connection is a connection the tool must be callable on; only a
	// token's Tools tab offers it.
	Connection string
}

func scriptFilterOf(q url.Values) scriptFilter {
	f := scriptFilter{listFilter: listFilterOf(q), Writes: q.Get("writes") != ""}
	if t := q.Get("type"); t == "built-in" || slices.Contains(spec.Types(), t) {
		f.Type = t
	}
	if k := q.Get("kind"); k == "script" || k == "stream" || k == "builtin" {
		f.Kind = k
	}
	if c := q.Get("connection"); len(c) <= 64 {
		f.Connection = c
	}
	return f
}

func (f scriptFilter) values() url.Values {
	q := url.Values{}
	f.put(q)
	if f.Type != "" {
		q.Set("type", f.Type)
	}
	if f.Kind != "" {
		q.Set("kind", f.Kind)
	}
	if f.Writes {
		q.Set("writes", "1")
	}
	if f.Connection != "" {
		q.Set("connection", f.Connection)
	}
	return q
}

func (f scriptFilter) any() bool { return len(f.values()) > 0 }

func scriptsURL(q url.Values) string {
	if len(q) == 0 {
		return "/scripts"
	}
	return "/scripts?" + q.Encode()
}

func (f scriptFilter) matches(t toolRow) bool {
	switch {
	case f.Type != "" && t.Type != f.Type,
		f.Kind == "builtin" && !t.Builtin,
		f.Kind == "stream" && !t.Stream,
		f.Kind == "script" && (t.Builtin || t.Stream),
		f.Writes && !t.Writes,
		f.Connection != "" && !slices.Contains(t.Targets, f.Connection):
		return false
	}
	return f.match(t.Tags, append([]string{t.Name, t.Description}, t.Own...)...)
}

// newScriptForm is the New script dialog's fields.
type newScriptForm struct {
	Name, Type string
	Tags       []string
	NewTags    string
	Stream     bool
	// Open shows the dialog when the page loads, with Error and
	// TagsError on the fields.
	Open             bool
	Error, TagsError string
	// TagPick is the tag field, filled by scriptsView.
	TagPick tagPick
}

// filterView is a filtered list of tools with its filter bar, shared by
// Scripts and the Tools tabs of a connection and a token.
type filterView struct {
	// Base is the list's own address; Swap the id of the part a filter
	// change replaces.
	Base, Swap     string
	Rows           []toolRow
	Total, Matched int
	Filter         scriptFilter
	Filtered       bool
	// Active are the filters in force, each linking to the list without it.
	Active     []chip
	TagOptions []string
	Types      []string
	Kinds      []option
	// Connections, when set, offer the connection filter.
	Connections []string
}

var (
	scriptKinds = []option{{Value: "script", Label: "tools from scripts"}, {Value: "stream", Label: "stream scripts"}, {Value: "builtin", Label: "built-ins"}}
	toolKinds   = []option{{Value: "script", Label: "tools from scripts"}, {Value: "builtin", Label: "built-ins"}}
)

// Bar is the list's filter bar.
func (fv filterView) Bar() Filters {
	f := fv.Filter
	fields := []Field{}
	if len(fv.Connections) > 0 {
		fields = append(fields, filterSelect("connection", "Connection", "Any", f.Connection, optionsOf(fv.Connections)))
	}
	fields = append(fields,
		filterSelect("kind", "Kind", "Any", f.Kind, fv.Kinds),
		filterSelect("type", "Type", "Any", f.Type, optionsOf(fv.Types)),
		filterCheck("writes", "Writes", f.Writes))
	return Filters{Base: fv.Base, Swap: fv.Swap, Label: "Filter tools",
		Search: "name, description or tag", SearchRule: "Every word must match the name, the description or a tag",
		Q: f.Q, TagOptions: fv.TagOptions, Tags: f.Tags, Fields: fields, Active: fv.Active}
}

// Count is how many tools the list shows, of how many when filtered.
func (fv filterView) Count() string { return countText(fv.Filtered, fv.Matched, fv.Total) }

// url is the list's address under another filter.
func (fv filterView) url(f scriptFilter) string {
	if q := f.values(); len(q) > 0 {
		return fv.Base + "?" + q.Encode()
	}
	return fv.Base
}

// filterTools narrows all by the query into fv: the rows that match, with
// tag chips that narrow this list, the choices the bar offers, and the
// filters in force.
func filterTools(fv filterView, all []toolRow, q url.Values) filterView {
	f := scriptFilterOf(q)
	if !slices.Contains(fv.Connections, f.Connection) {
		f.Connection = ""
	}
	if !slices.ContainsFunc(fv.Kinds, func(o option) bool { return o.Value == f.Kind }) {
		f.Kind = ""
	}
	fv.Filter, fv.Filtered, fv.Total, fv.Types = f, f.any(), len(all), spec.Types()
	tags := map[string]bool{}
	for _, t := range all {
		for _, tag := range t.Tags {
			tags[tag] = true
		}
		if f.matches(t) {
			fv.Rows = append(fv.Rows, t)
		}
	}
	fv.Matched = len(fv.Rows)
	fv.TagOptions = slices.Sorted(maps.Keys(tags))
	if len(fv.TagOptions) > 500 {
		fv.TagOptions = fv.TagOptions[:500]
	}
	// Each of a row's own tags links to the list narrowed by it; each
	// active filter links to the list without it.
	with := func(lf listFilter) string {
		x := f
		x.listFilter = lf
		return fv.url(x)
	}
	for i := range fv.Rows {
		fv.Rows[i].Chips = f.tagChips(fv.Rows[i].Own, with)
	}
	fv.Active = f.active(with)
	drop := func(text string, change func(*scriptFilter)) {
		fv.Active = append(fv.Active, dropChip(f, text, change, fv.url))
	}
	if f.Type != "" {
		drop("type: "+f.Type, func(x *scriptFilter) { x.Type = "" })
	}
	if f.Kind != "" {
		i := slices.IndexFunc(fv.Kinds, func(o option) bool { return o.Value == f.Kind })
		drop(fv.Kinds[i].Label, func(x *scriptFilter) { x.Kind = "" })
	}
	if f.Writes {
		drop("writes", func(x *scriptFilter) { x.Writes = false })
	}
	if f.Connection != "" {
		drop("on: "+f.Connection, func(x *scriptFilter) { x.Connection = "" })
	}
	return fv
}

type scriptsData struct {
	filterView
	New newScriptForm
}

func (s *Server) scriptsView(r *http.Request, nf newScriptForm) (view, error) {
	v := s.newView(r, "Scripts", "/scripts")
	all, err := s.allTools()
	if err != nil {
		return v, err
	}
	// The New script dialog's query is not a filter.
	q := r.URL.Query()
	if r.URL.Path != "/scripts" {
		q = url.Values{}
	}
	if nf.Type == "" {
		nf.Type = "shell"
	}
	inUse, err := s.scriptTags()
	if err != nil {
		return v, err
	}
	nf.TagPick = makeTagPick("new", inUse, nf.Tags, nf.NewTags, nf.TagsError)
	d := scriptsData{filterView: filterTools(filterView{Base: "/scripts", Swap: "results", Kinds: scriptKinds}, all, q), New: nf}
	v.Data = d
	return v, nil
}

func (s *Server) scriptsPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.scriptsView(r, newScriptForm{})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.render(w, "scripts", v, http.StatusOK)
}

// newScript opens the editor on a starting definition for the name, type,
// tags and kind chosen in the New script dialog. Nothing is saved: the
// script is live only once the editor saves it. A refused choice comes
// back in the dialog, open, with what is wrong; /scripts/new alone opens
// the dialog.
func (s *Server) newScript(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nf := newScriptForm{Name: strings.TrimSpace(q.Get("name")), Type: q.Get("type"),
		Stream: q.Get("stream") != "", Open: true}
	nf.Tags, nf.NewTags = readTags(q)
	refuse := func(code int) {
		v, err := s.scriptsView(r, nf)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		s.render(w, "scripts", v, code)
	}
	if !q.Has("name") {
		refuse(http.StatusOK)
		return
	}
	def, body, ok := spec.Starter(nf.Name, nf.Type)
	switch {
	case !spec.NameRe.MatchString(nf.Name):
		nf.Error = "A name is 2 to 64 lowercase letters, digits and underscores, starting with a letter."
	case builtin.Reserved(nf.Name):
		nf.Error = fmt.Sprintf("%s is the name of a built-in tool.", nf.Name)
	case !ok:
		nf.Error = "Choose one of the listed types."
	default:
		if _, _, err := s.cfg.Owner.Store.GetScript(nf.Name); err == nil {
			nf.Error = fmt.Sprintf("There is already a script named %s.", nf.Name)
		} else if !errors.Is(err, store.ErrNotFound) {
			s.fail(w, r, err)
			return
		}
	}
	nf.TagsError = tagProblem(nf.Tags)
	if nf.Error != "" || nf.TagsError != "" {
		refuse(http.StatusUnprocessableEntity)
		return
	}
	if nf.Stream {
		def.Stream = true
		def.Output = nil
		def.Description = "Describe the stream: what it reads on stdin and writes on stdout."
		body += streamStarterNote
	}
	// The tags go to the editor's chips, not the definition's text.
	s.renderEditor(w, r, editorData{New: true, Name: nf.Name, Definition: indentJSON(def), Body: body, Tags: nf.Tags}, http.StatusOK)
}

// streamStarterNote is added to a new stream script's body.
const streamStarterNote = "# A stream script: stdin and stdout are the tunnel's bytes. It runs only as a\n# connection's script service, with the params the service gives.\n"
