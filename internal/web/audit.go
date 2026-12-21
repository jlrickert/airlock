package web

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/audit"
)

// Audit page limits: rows shown at first, and rows one poll adds.
const (
	auditRows     = 200
	auditPollRows = 200
)

// auditWait is how long a poll waits for a new record before answering
// with none. It is a var so tests need not wait it out.
var auditWait = 25 * time.Second

// auditKnown are the attributes the table shows in a column of their
// own, and the one every record has.
var auditKnown = map[string]bool{audit.KeyActor: true, audit.KeyTool: true, audit.KeyTarget: true, audit.KeyOK: true,
	audit.KeyError: true, "duration_ms": true, "recording": true, "log": true}

type auditRow struct {
	Time                      time.Time
	Type, Actor, Tool, Target string
	Duration, Error, Other    string
	Recording                 string
	OK, HasOK                 bool
}

func auditRowOf(rec audit.Record) auditRow {
	row := auditRow{Time: rec.Time, Type: rec.Type, Actor: rec.Str(audit.KeyActor), Tool: rec.Str(audit.KeyTool),
		Target: rec.Str(audit.KeyTarget), Error: rec.Str(audit.KeyError), Recording: rec.Str("recording")}
	row.OK, row.HasOK = rec.Attrs[audit.KeyOK].(bool)
	switch ms := rec.Attrs["duration_ms"].(type) {
	case int64:
		row.Duration = strconv.FormatInt(ms, 10) + " ms"
	case float64:
		row.Duration = strconv.FormatFloat(ms, 'f', 0, 64) + " ms"
	case nil:
	default:
		row.Duration = fmt.Sprint(ms) + " ms"
	}
	var other []string
	for _, k := range slices.Sorted(maps.Keys(rec.Attrs)) {
		if !auditKnown[k] {
			other = append(other, fmt.Sprintf("%s=%v", k, rec.Attrs[k]))
		}
	}
	row.Other = strings.Join(other, " ")
	return row
}

// auditRowsOf is the records newest first, as the page shows them.
func auditRowsOf(recs []audit.Record) []auditRow {
	rows := make([]auditRow, len(recs))
	for i, rec := range recs {
		rows[len(recs)-1-i] = auditRowOf(rec)
	}
	return rows
}

type auditData struct {
	Live       bool
	Connection string
	Actor      string
	Tool       string
	Type       string
	Rows       []auditRow
	// Next is the sequence number to wait after; Query keeps the filter.
	Next  uint64
	Query string
}

// Bar is the page's filter bar: a plain form, since the table under it
// is live.
func (d auditData) Bar() Filters {
	text := func(name, label, value string, max int) Field {
		return Field{Name: name, Label: label, Value: value, MaxLength: max, Capitalize: "none", Autocomplete: "off"}
	}
	b := Filters{Base: "/audit", Label: "Filter records", Fields: []Field{
		text("connection", "Connection", d.Connection, 63),
		text("actor", "Who", d.Actor, 63),
		text("tool", "Tool", d.Tool, 64),
		text("type", "Event", d.Type, 32),
	}}
	link := func(x auditData) string {
		if q := x.values(); len(q) > 0 {
			return "/audit?" + q.Encode()
		}
		return "/audit"
	}
	if d.Connection != "" {
		b.Active = append(b.Active, dropChip(d, "connection: "+d.Connection, func(x *auditData) { x.Connection = "" }, link))
	}
	if d.Actor != "" {
		b.Active = append(b.Active, dropChip(d, "who: "+d.Actor, func(x *auditData) { x.Actor = "" }, link))
	}
	if d.Tool != "" {
		b.Active = append(b.Active, dropChip(d, "tool: "+d.Tool, func(x *auditData) { x.Tool = "" }, link))
	}
	if d.Type != "" {
		b.Active = append(b.Active, dropChip(d, "event: "+d.Type, func(x *auditData) { x.Type = "" }, link))
	}
	return b
}

// values is the filter as a query.
func (d auditData) values() url.Values {
	q := url.Values{}
	for k, v := range map[string]string{"connection": d.Connection, "actor": d.Actor, "tool": d.Tool, "type": d.Type} {
		if v != "" {
			q.Set(k, v)
		}
	}
	return q
}

// Table is the records, with the row that waits for newer ones.
func (d auditData) Table() Activity {
	w := "/audit/wait?after=" + strconv.FormatUint(d.Next, 10)
	if d.Query != "" {
		w += "&" + d.Query
	}
	return Activity{Live: d.Live, Rows: d.Rows, Watch: w, Empty: "Nothing yet. New records appear here as they happen."}
}

func auditFilter(r *http.Request) (audit.Filter, string) {
	in := r.URL.Query()
	get := func(k string) string { return strings.TrimSpace(in.Get(k)) }
	f := audit.Filter{Connection: get("connection"), Actor: get("actor"), Tool: get("tool"), Type: get("type")}
	d := auditData{Connection: f.Connection, Actor: f.Actor, Tool: f.Tool, Type: f.Type}
	return f, d.values().Encode()
}

func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	f, q := auditFilter(r)
	d := auditData{Live: s.cfg.Records != nil, Connection: f.Connection, Actor: f.Actor, Tool: f.Tool, Type: f.Type, Query: q}
	if s.cfg.Records != nil {
		recs, next := s.cfg.Records.Read(0, f, auditRows)
		d.Rows, d.Next = auditRowsOf(recs), next
	}
	s.show(w, r, "audit", "Audit", "/audit", d, http.StatusOK)
}

// auditWait answers the page's long poll: the rows newer than after, once
// there are any or the wait is over, with the element that asks again.
func (s *Server) auditWaitRows(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Records == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	if err != nil {
		http.Error(w, "after must be a sequence number", http.StatusBadRequest)
		return
	}
	f, q := auditFilter(r)
	ctx, cancel := context.WithTimeout(r.Context(), auditWait)
	defer cancel()
	recs, next := s.cfg.Records.WaitNewer(ctx, after, f, auditPollRows)
	if r.Context().Err() != nil {
		return
	}
	s.renderFragment(w, "audit", "activity-rows", auditData{Live: true, Rows: auditRowsOf(recs), Next: next, Query: q}.Table(), http.StatusOK)
}
