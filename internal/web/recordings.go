package web

import (
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/live"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/wire"
)

// recordingRows is how many transcripts the page lists.
const recordingRows = 100

// recordingsData is the recordings page: open sessions and transcripts.
// CSRF is repeated because the open sessions are refreshed on their own.
type recordingsData struct {
	CSRF string
	// Shells is false when shells are off, so there is no open list.
	Shells bool
	// PerConnection, Idle and Max state the limits.
	PerConnection int
	Idle, Max     string
	Open          []shellRow
	Recordings    []recordingRow
	// Filter is what the list is narrowed to; ID shows one transcript.
	Filter recFilter
	ID     string
	// The filter's choices: connections (those that exist, and those
	// only transcripts name), who values and kinds in the transcripts,
	// and the tags on connections.
	ConnOptions, WhoOptions, TagOptions []string
	Kinds                               []option
	// Active lists the filters in force, each a link to the list without
	// it; Total and Matched count transcripts within retention.
	Active         []chip
	Total, Matched int
	// More is true when the list was cut at recordingRows.
	More bool
}

// recordingKinds are the kinds a transcript may have, as the filter names
// them.
var recordingKinds = []option{
	{Value: recording.KindShell, Label: "shell"},
	{Value: recording.KindExec, Label: "command"},
	{Value: recording.KindRunCommand, Label: "run_command"},
	{Value: recording.KindSubsystem, Label: "sftp"},
}

// recFilter narrows the transcripts: each field set must match, and the
// connection must have every tag.
type recFilter struct {
	Connection, Who, Kind string
	// Tags must all be on the connection; there are no search words.
	listFilter
}

func recFilterOf(q url.Values) recFilter {
	f := recFilter{Connection: strings.TrimSpace(q.Get("connection")), Who: strings.TrimSpace(q.Get("who")),
		listFilter: listFilter{Tags: listFilterOf(q).Tags}}
	for _, k := range recordingKinds {
		if q.Get("kind") == k.Value {
			f.Kind = k.Value
		}
	}
	return f
}

func (f recFilter) values() url.Values {
	q := url.Values{}
	for k, v := range map[string]string{"connection": f.Connection, "who": f.Who, "kind": f.Kind} {
		if v != "" {
			q.Set(k, v)
		}
	}
	f.put(q)
	return q
}

func (f recFilter) url() string {
	if q := f.values(); len(q) > 0 {
		return "/recordings?" + q.Encode()
	}
	return "/recordings"
}

// matches reports whether a transcript passes; tags are those its
// connection has now (none when it is gone).
func (f recFilter) matches(in recording.Info, tags map[string][]string) bool {
	if f.Connection != "" && in.Connection != f.Connection || f.Who != "" && in.Who != f.Who || f.Kind != "" && in.Kind != f.Kind {
		return false
	}
	return f.match(tags[in.Connection])
}

type shellRow struct {
	ID, Kind, WhoKind, Name, Addr, Connection string
	Age, Idle                                 string
}

type recordingRow struct {
	recording.Info
	Size string
}

func (s *Server) openShells(d *recordingsData) {
	if s.cfg.Owner.Shells == nil {
		return
	}
	now := s.cfg.Now()
	l := s.cfg.Owner.Shells.Limits()
	d.Shells, d.PerConnection, d.Idle, d.Max = true, l.PerConnection, limitText(l.IdleTimeout), limitText(l.MaxDuration)
	for _, o := range s.cfg.Owner.Live.Shells() {
		d.Open = append(d.Open, shellRow{ID: o.ID, Kind: o.Mode, WhoKind: o.Kind, Name: o.Name, Addr: o.Addr,
			Connection: o.Connection, Age: human.Duration(now.Sub(o.Opened)), Idle: human.Duration(now.Sub(o.LastActive))})
	}
}

func (s *Server) recordingsPage(w http.ResponseWriter, r *http.Request) {
	v := s.newView(r, "Recordings", "/recordings")
	q := r.URL.Query()
	d := recordingsData{CSRF: v.CSRF, Filter: recFilterOf(q), ID: strings.TrimSpace(q.Get("id")), Kinds: recordingKinds}
	s.openShells(&d)
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tags := map[string][]string{}
	for _, c := range conns {
		tags[c.Name] = c.Tags
		d.ConnOptions = append(d.ConnOptions, c.Name)
	}
	if d.TagOptions, err = s.connectionTags(); err != nil {
		s.fail(w, r, err)
		return
	}
	// Every transcript within retention: List reads each header whatever
	// the filter, so the choices cost nothing more.
	all, err := s.cfg.Owner.Recordings.List(recording.Filter{})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	d.Total = len(all)
	var list []recording.Info
	for _, in := range all {
		if !slices.Contains(d.ConnOptions, in.Connection) {
			d.ConnOptions = append(d.ConnOptions, in.Connection)
		}
		if !slices.Contains(d.WhoOptions, in.Who) {
			d.WhoOptions = append(d.WhoOptions, in.Who)
		}
		if d.ID != "" {
			if in.ID == d.ID {
				list = append(list, in)
			}
		} else if d.Filter.matches(in, tags) {
			list = append(list, in)
		}
	}
	slices.Sort(d.ConnOptions)
	slices.Sort(d.WhoOptions)
	d.Matched = len(list)
	if len(list) > recordingRows {
		list, d.More = list[:recordingRows], true
	}
	for _, in := range list {
		d.Recordings = append(d.Recordings, recordingRow{Info: in, Size: human.Bytes(in.Size)})
	}
	f := d.Filter
	link := func(x recFilter) string { return x.url() }
	drop := func(text string, change func(*recFilter)) {
		d.Active = append(d.Active, dropChip(f, text, change, link))
	}
	if f.Connection != "" {
		drop("connection: "+f.Connection, func(x *recFilter) { x.Connection = "" })
	}
	if f.Who != "" {
		drop("who: "+f.Who, func(x *recFilter) { x.Who = "" })
	}
	if f.Kind != "" {
		drop("kind: "+kindText(f.Kind), func(x *recFilter) { x.Kind = "" })
	}
	d.Active = append(d.Active, f.active(func(lf listFilter) string {
		x := f
		x.listFilter = lf
		return x.url()
	})...)
	if d.ID != "" {
		d.Active = append([]chip{{Text: "recording: " + d.ID, URL: "/recordings"}}, d.Active...)
	}
	v.Data = d
	s.render(w, "recordings", v, http.StatusOK)
}

// Bar is the page's filter bar.
func (d recordingsData) Bar() Filters {
	f := d.Filter
	who := filterSelect("who", "Who", "Anyone", f.Who, optionsOf(d.WhoOptions))
	who.Help = Help{ID: "who", Label: "About who", Text: "Who opened the session, as a kind and a name: `sshkey:laptop` or `sshcert:owner:12` through the SSH endpoint, `owner:NAME` from the CLI, `agent:ci` for an agent token."}
	return Filters{Base: "/recordings", Swap: "results", Label: "Filter recordings", TagOptions: d.TagOptions, Tags: f.Tags,
		Fields: []Field{filterSelect("connection", "Connection", "Any", f.Connection, optionsOf(d.ConnOptions)), who,
			filterSelect("kind", "Kind", "Any", f.Kind, d.Kinds)},
		Active: d.Active}
}

// Count is how many transcripts the list shows, of how many when
// filtered.
func (d recordingsData) Count() string { return countText(len(d.Active) > 0, d.Matched, d.Total) }

// kindText is how the page names a transcript's kind.
func kindText(kind string) string {
	for _, k := range recordingKinds {
		if k.Value == kind {
			return k.Label
		}
	}
	return kind
}

// openShellList answers the page's refresh with the open sessions.
func (s *Server) openShellList(w http.ResponseWriter, r *http.Request) {
	ws, _ := sessionFrom(r.Context())
	d := recordingsData{CSRF: ws.CSRF}
	s.openShells(&d)
	s.renderFragment(w, "recordings", "open", d, http.StatusOK)
}

// endShell ends an open session. It only takes access away, so it needs no
// fresh sign-in.
func (s *Server) endShell(w http.ResponseWriter, r *http.Request) {
	id := r.PostFormValue("id")
	if s.cfg.Owner.Shells == nil || s.cfg.Owner.End(who(r), live.Shell, id) != nil {
		redirectNotice(w, r, "/recordings", "shell-gone")
		return
	}
	redirectNotice(w, r, "/recordings", "shell-ended")
}

// downloadRecording sends a transcript. Transcripts hold whatever was typed,
// passwords included, so this needs a fresh sign-in and is audited.
func (s *Server) downloadRecording(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, _, err := s.cfg.Owner.ReadRecording(who(r), id, "download", nil, "")
	if owner.Code(err) == wire.CodeNotFound {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/x-asciicast")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.cast"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.Copy(w, f)
}
