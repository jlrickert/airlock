package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/textdiff"
)

// diffContext is how many unchanged lines a diff shows around a change.
const diffContext = 3

// ---- one script ----

type paramRow struct {
	Name, Type, Default, Rules, Description string
	Required                                bool
}

// paramRows describes a parameter schema as rows of a table.
func paramRows(sc spec.Schema) []paramRow {
	names := make([]string, 0, len(sc.Properties))
	for n := range sc.Properties {
		names = append(names, n)
	}
	slices.Sort(names)
	rows := make([]paramRow, 0, len(names))
	for _, n := range names {
		p := sc.Properties[n]
		typ := p.Type
		if p.Type == "array" && p.Items != nil {
			typ = "array of " + p.Items.Type
		}
		rows = append(rows, paramRow{Name: n, Type: typ, Default: string(p.Default), Rules: rules(p),
			Description: p.Description, Required: slices.Contains(sc.Required, n)})
	}
	return rows
}

func rules(p *spec.Property) string {
	var r []string
	add := func(p *spec.Property, prefix string) {
		if len(p.Enum) > 0 {
			r = append(r, prefix+"one of "+strings.Join(p.Enum, ", "))
		}
		if p.Pattern != "" {
			r = append(r, prefix+"matches "+p.Pattern)
		}
		if p.MaxLength != nil {
			r = append(r, fmt.Sprintf("%sat most %d characters", prefix, *p.MaxLength))
		}
		if p.Minimum != nil {
			r = append(r, fmt.Sprintf("%sat least %d", prefix, *p.Minimum))
		}
		if p.Maximum != nil {
			r = append(r, fmt.Sprintf("%sat most %d", prefix, *p.Maximum))
		}
		if p.AllowLeadingDash {
			r = append(r, prefix+"may start with -")
		}
	}
	add(p, "")
	if p.MaxItems != nil {
		r = append(r, fmt.Sprintf("at most %d items", *p.MaxItems))
	}
	if p.Items != nil {
		add(p.Items, "each ")
	}
	return strings.Join(r, "; ")
}

type versionRow struct {
	Version int
	Created time.Time
	Note    string
	SHA256  string
	Current bool
}

type scriptData struct {
	Name            string
	Current, Latest int
	// Shown is the version on the page; Old is set when it is not current.
	Shown      store.ScriptVersion
	Old        bool
	Definition string
	Body       string
	Params     []paramRow
	History    []versionRow
	// Problem is why a delete was refused.
	Problem string
	CanRun  bool
	// Tab is the open tab: overview, source, history or access.
	Tab  string
	Tabs []tabItem
	// Tags are the shown version's own tags, as chips to the list.
	Tags []chip
	// TagPick is the Edit tags dialog, which changes the live version's
	// tags; TagsOpen opens it again with a problem.
	TagPick  tagPick
	TagsOpen bool
	// Access lists the tokens that may call the script, and Services the
	// connection services that run it (a stream script).
	Access   []accessRow
	Services []string
}

// accessRow is one token that may call a tool, why, and where.
type accessRow struct {
	Token   string
	Reason  string
	Targets []string
	Expired bool
}

// scriptTabs are a script's tabs.
var scriptTabs = tabSet{Base: "/scripts/{name}", Tabs: []tabDef{
	{"overview", "Overview"}, {"source", "Source"}, {"history", "History"}, {"access", "Access"},
}}

// scriptURL is a tab of a script's page, keeping the version shown.
func scriptURL(name, tab string, version int) string {
	u := scriptTabs.url(name, tab)
	if version > 0 {
		u += "?version=" + strconv.Itoa(version)
	}
	return u
}

// reasonText says why a token may, or may not, call a tool or reach a
// connection, from a store reason.
func reasonText(reason string) string {
	switch {
	case reason == "all":
		return "all"
	case reason == "name":
		return "by name"
	case strings.HasPrefix(reason, "tag:"):
		return "by tag " + strings.TrimPrefix(reason, "tag:")
	case strings.HasPrefix(reason, "denied:tag:"):
		return "denied by tag " + strings.TrimPrefix(reason, "denied:tag:")
	case reason == "denied:name":
		return "denied by name"
	case reason == "":
		return "not allowed"
	}
	return reason
}

// access lists the agent tokens that may call a script, with the
// connections they reach: every script is offered on every connection.
func (s *Server) access(def spec.Definition) ([]accessRow, error) {
	if def.Stream {
		return nil, nil
	}
	toks, err := s.cfg.Owner.Store.ListTokens()
	if err != nil {
		return nil, err
	}
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return nil, err
	}
	tags := def.ToolTags()
	now := s.cfg.Now()
	var out []accessRow
	for _, t := range toks {
		if t.Kind != store.TokenAgent {
			continue
		}
		reason := t.ToolReason(def.Name, tags)
		if !store.Allowed(reason) {
			continue
		}
		row := accessRow{Token: t.Name, Reason: reasonText(reason), Expired: t.Expired(now)}
		for _, c := range conns {
			if t.AllowsConnection(&c) {
				row.Targets = append(row.Targets, c.Name)
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// servicesUsing lists the connection services that run a script.
func (s *Server) servicesUsing(name string) ([]string, error) {
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return nil, err
	}
	var users []string
	for _, c := range conns {
		for _, row := range serviceRows(c.Services) {
			if c.Services[row.Name].Script == name {
				users = append(users, c.Name+" ("+row.Name+")")
			}
		}
	}
	return users, nil
}

func (s *Server) scriptView(r *http.Request, name string) (view, error) {
	sc, cur, err := s.cfg.Owner.Store.GetScript(name)
	if err != nil {
		return view{}, err
	}
	shown := cur
	if q := r.URL.Query().Get("version"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 {
			return view{}, fmt.Errorf("version %q: %w", q, store.ErrNotFound)
		}
		if shown, err = s.cfg.Owner.Store.ScriptVersionAt(name, n); err != nil {
			return view{}, err
		}
	}
	hist, err := s.cfg.Owner.Store.ScriptHistory(name)
	if err != nil {
		return view{}, err
	}
	d := scriptData{Name: sc.Name, Current: sc.Current, Latest: sc.Latest, Shown: shown, Old: shown.Version != sc.Current,
		Definition: indentJSON(shown.Definition), Body: string(shown.Body), Params: paramRows(shown.Definition.Params),
		CanRun: s.cfg.Tools != nil && !shown.Definition.Stream, Tab: scriptTabs.of(r)}
	for i := len(hist) - 1; i >= 0; i-- {
		h := hist[i]
		d.History = append(d.History, versionRow{Version: h.Version, Created: h.Created, Note: h.Note,
			SHA256: h.SHA256[:min(12, len(h.SHA256))], Current: h.Version == sc.Current})
	}
	d.Tags = tagChips(shown.Definition.Tags)
	inUse, err := s.scriptTags()
	if err != nil {
		return view{}, err
	}
	d.TagPick = makeTagPick("edit", inUse, cur.Definition.Tags, "", "")
	// Access is about the live version: it is what agents get.
	if d.Access, err = s.access(cur.Definition); err != nil {
		return view{}, err
	}
	if d.Services, err = s.servicesUsing(name); err != nil {
		return view{}, err
	}
	keep := 0
	if d.Old {
		keep = shown.Version
	}
	access := len(d.Access)
	if cur.Definition.Stream {
		access = len(d.Services)
	}
	d.Tabs = scriptTabs.items(name, d.Tab, func(key string, t *tabItem) bool {
		t.URL = scriptURL(name, key, keep)
		switch key {
		case "history":
			t.Count = len(d.History)
		case "access":
			t.Count = access
		}
		return true
	})
	v := s.newView(r, sc.Name, "/scripts")
	v.Data = d
	return v, nil
}

func (s *Server) scriptPage(w http.ResponseWriter, r *http.Request) {
	v, err := s.scriptView(r, r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	s.render(w, "script", v, http.StatusOK)
}

// saveScriptTags sets the live version's tags, as a new version.
func (s *Server) saveScriptTags(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	_, cur, err := s.cfg.Owner.Store.GetScript(name)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	tags, newText := readTags(r.PostForm)
	if problem := tagProblem(tags); problem != "" {
		v, err := s.scriptView(r, name)
		if err != nil {
			s.storeError(w, r, err)
			return
		}
		d := v.Data.(scriptData)
		d.TagPick = makeTagPick("edit", optionTags(d.TagPick), tags, newText, problem)
		d.TagsOpen = true
		v.Data = d
		s.render(w, "script", v, http.StatusUnprocessableEntity)
		return
	}
	back := "/scripts/" + url.PathEscape(name)
	if slices.Equal(tags, spec.NormalizeTags(cur.Definition.Tags)) {
		http.Redirect(w, r, back, http.StatusSeeOther)
		return
	}
	def := cur.Definition
	def.Tags = tags
	note := "tags: " + strings.Join(tags, ", ")
	if len(tags) == 0 {
		note = "tags: none"
	}
	_, err = s.cfg.Owner.SaveScript(who(r), def, cur.Body, store.ScriptEdit{Note: note, Mode: store.SaveUpdate})
	if errors.Is(err, store.ErrInvalid) {
		v, verr := s.scriptView(r, name)
		if verr != nil {
			s.storeError(w, r, verr)
			return
		}
		d := v.Data.(scriptData)
		d.TagPick = makeTagPick("edit", optionTags(d.TagPick), tags, newText, strings.Join(problemList(err), " "))
		d.TagsOpen = true
		v.Data = d
		s.render(w, "script", v, http.StatusUnprocessableEntity)
		return
	}
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, back, "script-tags-saved")
}

func (s *Server) rollbackScript(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	n, err := strconv.Atoi(r.PostFormValue("version"))
	if err != nil || n < 1 {
		s.storeError(w, r, fmt.Errorf("version: %w", store.ErrNotFound))
		return
	}
	if err := s.cfg.Owner.RollbackScript(who(r), name, n); err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, scriptTabs.url(name, "history"), "script-rolled-back")
}

func (s *Server) deleteScript(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.cfg.Owner.DeleteScript(who(r), name)
	if errors.Is(err, store.ErrInUse) {
		v, verr := s.scriptView(r, name)
		if verr != nil {
			s.storeError(w, r, verr)
			return
		}
		d := v.Data.(scriptData)
		users := d.Services
		d.Problem = "Remove the tunnel services that use it before deleting it: " + strings.Join(users, ", ") + "."
		v.Data = d
		s.render(w, "script", v, http.StatusConflict)
		return
	}
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, "/scripts", "script-deleted")
}

// ---- the editor ----

type editorData struct {
	// New is a script that is not saved yet; Name is fixed either way.
	New  bool
	Name string
	// Base is the latest version when the editor opened, so a save can
	// notice a version saved meanwhile.
	Base             int
	Definition, Body string
	Note             string
	Problems         []string
	Types            []typeRow
	// Tags are the script's own tags, kept out of the definition's text:
	// the editor shows them as chips (TagPick), with NewTags typed beside
	// them and TagsError what is wrong with them.
	Tags      []string
	NewTags   string
	TagsError string
	TagPick   tagPick
}

type typeRow struct {
	Type        string
	Interpreter string
}

func (s *Server) renderEditor(w http.ResponseWriter, r *http.Request, d editorData, code int) {
	title := "New script " + d.Name
	if !d.New {
		title = "Edit " + d.Name
	}
	for _, t := range spec.Types() {
		in := strings.Join(spec.DefaultInterpreters[t], " ")
		if in == "" {
			in = "set interpreter in the definition"
		}
		d.Types = append(d.Types, typeRow{Type: t, Interpreter: in})
	}
	inUse, _ := s.scriptTags()
	d.TagPick = makeTagPick("editor", inUse, d.Tags, d.NewTags, d.TagsError)
	s.show(w, r, "script-edit", title, "/scripts", d, code)
}

func (s *Server) editScript(w http.ResponseWriter, r *http.Request) {
	v, err := s.scriptView(r, r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	sd := v.Data.(scriptData)
	def, tags := withoutTags(sd.Shown.Definition)
	d := editorData{Name: sd.Name, Base: sd.Latest, Definition: indentJSON(def), Body: sd.Body, Tags: tags}
	if sd.Old {
		d.Note = fmt.Sprintf("From version %d", sd.Shown.Version)
	}
	s.renderEditor(w, r, d, http.StatusOK)
}

// withoutTags splits a definition's tags from it, for the editor, which
// shows them as chips rather than in the definition's text.
func withoutTags(def spec.Definition) (spec.Definition, []string) {
	tags := def.Tags
	def.Tags = nil
	return def, tags
}

// editorTags are the tags a save gives the script: those ticked or typed
// beside the definition, and any still written in it.
func editorTags(r *http.Request, def spec.Definition) (tags []string, newText string) {
	tags, newText = readTags(r.PostForm)
	return spec.NormalizeTags(append(tags, def.Tags...)), newText
}

// decodeDefinition reads a definition the way the CLI reads tool.json:
// unknown fields are mistakes, and nothing may follow the object.
func decodeDefinition(text string) (spec.Definition, error) {
	var d spec.Definition
	dec := json.NewDecoder(strings.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return d, fmt.Errorf("the definition is not valid JSON for a tool: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return d, errors.New("the definition has text after its closing brace")
	}
	return d, nil
}

// checkEditor validates what the editor holds. name is the script's fixed
// name.
func checkEditor(name, defText, body string) (spec.Definition, []string) {
	def, err := decodeDefinition(defText)
	if err != nil {
		return def, []string{err.Error()}
	}
	if def.Name != name {
		return def, []string{fmt.Sprintf("The definition's name must stay %q.", name)}
	}
	if err := store.CheckScript(def, []byte(body)); err != nil {
		return def, problemList(err)
	}
	return def, nil
}

// problemList splits a validation error into the problems it reports.
func problemList(err error) []string {
	var pe *spec.ProblemError
	if errors.As(err, &pe) {
		return pe.Problems
	}
	return []string{strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")}
}

// editorForm reads the editor's fields. Browsers send a textarea's line
// breaks as CRLF; the store keeps what a file would hold.
func editorForm(r *http.Request) (defText, body, note string) {
	lf := func(s string) string { return strings.ReplaceAll(s, "\r\n", "\n") }
	return lf(r.PostFormValue("definition")), lf(r.PostFormValue("body")), strings.TrimSpace(r.PostFormValue("note"))
}

// validateScript answers the editor's live check with a fragment.
func (s *Server) validateScript(w http.ResponseWriter, r *http.Request) {
	defText, body, _ := editorForm(r)
	def, problems := checkEditor(r.PostFormValue("name"), defText, body)
	if problems == nil {
		tags, _ := editorTags(r, def)
		if p := tagProblem(tags); p != "" {
			problems = []string{p}
		}
	}
	s.renderFragment(w, "script-edit", "check", problems, http.StatusOK)
}

func (s *Server) createScript(w http.ResponseWriter, r *http.Request) {
	s.saveScript(w, r, r.PostFormValue("name"), store.SaveCreate)
}

func (s *Server) updateScript(w http.ResponseWriter, r *http.Request) {
	s.saveScript(w, r, r.PathValue("name"), store.SaveUpdate)
}

func (s *Server) saveScript(w http.ResponseWriter, r *http.Request, name string, mode store.SaveMode) {
	defText, body, note := editorForm(r)
	d := editorData{New: mode == store.SaveCreate, Name: name, Definition: defText, Body: body, Note: note}
	d.Base, _ = strconv.Atoi(r.PostFormValue("base"))
	refuse := func(code int, problems ...string) {
		d.Problems = problems
		s.renderEditor(w, r, d, code)
	}
	if mode == store.SaveCreate && !spec.NameRe.MatchString(name) {
		refuse(http.StatusUnprocessableEntity, "A name is 2 to 64 lowercase letters, digits and underscores, starting with a letter.")
		return
	}
	def, problems := checkEditor(name, defText, body)
	d.Tags, d.NewTags = editorTags(r, def)
	if problems != nil {
		refuse(http.StatusUnprocessableEntity, problems...)
		return
	}
	if p := tagProblem(d.Tags); p != "" {
		d.TagsError = p
		refuse(http.StatusUnprocessableEntity, p)
		return
	}
	def.Tags = d.Tags
	v, err := s.cfg.Owner.SaveScript(who(r), def, []byte(body), store.ScriptEdit{Note: note, Mode: mode, Base: d.Base})
	switch {
	case errors.Is(err, store.ErrStale):
		// Saving again goes ahead: the other version stays in history.
		sc, _, gerr := s.cfg.Owner.Store.GetScript(name)
		if gerr != nil {
			s.storeError(w, r, gerr)
			return
		}
		started := d.Base
		d.Base = sc.Latest
		refuse(http.StatusConflict, fmt.Sprintf("Version %d was saved after you opened the editor (you started from version %d). Compare it in the history, then save again to keep your text as a new version.", sc.Latest, started))
		return
	case errors.Is(err, store.ErrExists):
		refuse(http.StatusConflict, fmt.Sprintf("There is already a script named %s.", name))
		return
	case errors.Is(err, store.ErrInvalid):
		refuse(http.StatusUnprocessableEntity, problemList(err)...)
		return
	case err != nil:
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, scriptTabs.url(v.Script, "overview"), "script-saved")
}

// ---- diff ----

// diffSection is the changes to one part of a script. ID is its
// section's id; Old and New name its two sides for a screen reader.
type diffSection struct {
	ID, Title string
	Old, New  string
	Hunks     []textdiff.Hunk
	Changed   bool
}

// diffOf is the section of part's changes from a to b.
func diffOf(title, a, b, oldSide, newSide string) diffSection {
	h := textdiff.Hunks(textdiff.Lines(a, b), diffContext)
	return diffSection{ID: "diff-" + strings.ToLower(title), Title: title, Old: oldSide, New: newSide, Hunks: h, Changed: len(h) > 0}
}

type diffData struct {
	Name     string
	From, To int
	Versions []int
	Sections []diffSection
}

// VersionOptions are the versions to compare, newest first.
func (d diffData) VersionOptions() []option {
	out := make([]option, len(d.Versions))
	for i, v := range d.Versions {
		n := strconv.Itoa(v)
		out[i] = option{Value: n, Label: n}
	}
	return out
}

func (s *Server) diffScript(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	sc, _, err := s.cfg.Owner.Store.GetScript(name)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	version := func(key string, def int) int {
		if n, err := strconv.Atoi(r.URL.Query().Get(key)); err == nil && n >= 1 && n <= sc.Latest {
			return n
		}
		return def
	}
	to := version("to", sc.Current)
	from := version("from", max(1, to-1))
	a, err := s.cfg.Owner.Store.ScriptVersionAt(name, from)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	b, err := s.cfg.Owner.Store.ScriptVersionAt(name, to)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	d := diffData{Name: sc.Name, From: from, To: to}
	for n := sc.Latest; n >= 1; n-- {
		d.Versions = append(d.Versions, n)
	}
	for _, part := range []struct{ title, a, b string }{
		{"Definition", indentJSON(a.Definition), indentJSON(b.Definition)},
		{"Script", string(a.Body), string(b.Body)},
	} {
		d.Sections = append(d.Sections, diffOf(part.title, part.a, part.b, fmt.Sprint("Line in ", from), fmt.Sprint("Line in ", to)))
	}
	s.show(w, r, "script-diff", "Compare "+sc.Name, "/scripts", d, http.StatusOK)
}

// indentJSON is a definition as the editor and diff show it.
func indentJSON(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Sprintf("(cannot show: %v)\n", err)
	}
	return buf.String()
}

// tagChips are a tool's tags, each linking to the tools that have it.
func tagChips(tags []string) []chip {
	var out []chip
	for _, t := range tags {
		out = append(out, chip{Text: t, URL: scriptsURL(url.Values{"tag": {t}})})
	}
	return out
}
