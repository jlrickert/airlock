package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// runTimeout bounds a tool run, fan-out and all; the tool's own timeout
// is usually far shorter.
const runTimeout = 15 * time.Minute

// Kinds of run form field.
const (
	fieldText   = "text"
	fieldSelect = "select"
	fieldNumber = "number"
	fieldBool   = "bool"
	fieldLines  = "lines"
)

// runField is one parameter of a tool as a form field.
type runField struct {
	Name, Kind, Description, Rules, Default string
	Options                                 []string
	Min, Max                                string
	Required                                bool
	// ItemInteger is a list of whole numbers rather than of text.
	ItemInteger bool
	Value       string
}

// Field is the form field of the parameter, named p_NAME.
func (f runField) Field() Field {
	hint := f.Description
	add := func(s string) {
		if hint != "" {
			hint += " "
		}
		hint += s
	}
	if f.Rules != "" {
		add("(" + f.Rules + ")")
	}
	if f.Default != "" {
		add("Default " + f.Default + ".")
	}
	if f.Kind == fieldLines && hint != "" {
		hint += " One item per line."
	}
	out := Field{Name: "p_" + f.Name, ID: "p-" + f.Name, Label: f.Name, Mono: true, Value: f.Value, Hint: hint, Required: f.Required}
	if f.Required {
		out.Badge = &Badge{Class: "warn", Text: "required"}
	}
	switch f.Kind {
	case fieldSelect:
		out.Kind, out.Options, out.Blank = kindSelect, optionsOf(f.Options), "(default)"
		if f.Required {
			out.Blank = "Choose…"
		}
	case fieldBool:
		out.Kind, out.Options, out.Blank, out.Required = kindSelect, optionsOf([]string{"true", "false"}), "(default)", false
	case fieldNumber:
		out.Type, out.InputMode, out.Min, out.Max = "number", "numeric", f.Min, f.Max
	case fieldLines:
		out.Rows = 3
	default:
		out.Autocomplete = "off"
	}
	return out
}

type runData struct {
	Tool        string
	Builtin     bool
	Description string
	HasDryRun   bool
	Connections []string
	Connection  string
	DryRun      bool
	Fields      []runField
	Problems    []string
	// Gone says the run asked for by ?ran= is no longer kept.
	Gone bool
	// Ran is set after a run: IsError and Result are what the agent would
	// have seen, Result as indented JSON; Res is it read for the page.
	Ran     bool
	IsError bool
	Result  string
	Res     runResult
	// Stdout, Stderr and Data are shown; with FullShown they are the whole
	// output, of which the agent got InlineBytes of stdout inline.
	Stdout, Stderr, Data string
	FullShown            bool
	InlineBytes          int
	// FullGone says the full output has expired.
	FullGone bool
}

// fullShowMax is the most full output the Run page shows in place;
// bigger output is downloaded.
const fullShowMax = 4 << 20

// runTool finds a tool and the connections that offer it.
func (s *Server) runTool(name string) (spec.Schema, runData, error) {
	d := runData{Tool: name}
	var params spec.Schema
	if t, ok := builtin.Get(name); ok {
		d.Builtin, d.Description, params = true, t.Description, t.Params
	} else {
		_, cur, err := s.cfg.Owner.Store.GetScript(name)
		if err != nil {
			return params, d, err
		}
		def := cur.Definition
		d.Description, d.HasDryRun, params = def.Description, def.DryRun != nil, def.Params
	}
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return params, d, err
	}
	roots := map[string]bool{}
	for _, c := range conns {
		tools, err := s.offers(c)
		if err != nil {
			return params, d, err
		}
		if slices.ContainsFunc(tools, func(t toolLink) bool { return t.Name == name }) {
			d.Connections = append(d.Connections, c.Name)
			for r := range c.Roots {
				roots[r] = true
			}
		}
	}
	d.Fields = runFields(params, slices.Sorted(maps.Keys(roots)), d.Builtin)
	return params, d, nil
}

// runFields turns a parameter schema into form fields, required ones
// first. A built-in's root is a choice of the roots its connections have.
func runFields(sc spec.Schema, roots []string, isBuiltin bool) []runField {
	names := slices.Sorted(maps.Keys(sc.Properties))
	slices.SortStableFunc(names, func(a, b string) int {
		ra, rb := slices.Contains(sc.Required, a), slices.Contains(sc.Required, b)
		switch {
		case ra == rb:
			return 0
		case ra:
			return -1
		}
		return 1
	})
	out := make([]runField, 0, len(names))
	for _, n := range names {
		p := sc.Properties[n]
		f := runField{Name: n, Description: p.Description, Rules: rules(p), Default: string(p.Default),
			Required: slices.Contains(sc.Required, n)}
		switch {
		case isBuiltin && n == "root":
			f.Kind, f.Options, f.Rules = fieldSelect, roots, ""
		case p.Type == "boolean":
			f.Kind = fieldBool
		case p.Type == "integer":
			f.Kind = fieldNumber
			if p.Minimum != nil {
				f.Min = strconv.FormatInt(*p.Minimum, 10)
			}
			if p.Maximum != nil {
				f.Max = strconv.FormatInt(*p.Maximum, 10)
			}
		case p.Type == "array":
			f.Kind = fieldLines
			f.ItemInteger = p.Items != nil && p.Items.Type == "integer"
		case len(p.Enum) > 0:
			f.Kind, f.Options = fieldSelect, p.Enum
		default:
			f.Kind = fieldText
		}
		out = append(out, f)
	}
	return out
}

// paramsFromForm reads the fields into the tool's parameters. An empty
// field is left out, so the tool's default applies.
func paramsFromForm(r *http.Request, fields []runField) (map[string]json.RawMessage, []runField, []string) {
	params := map[string]json.RawMessage{}
	var problems []string
	put := func(name string, v any) {
		b, _ := json.Marshal(v)
		params[name] = b
	}
	for i := range fields {
		f := &fields[i]
		f.Value = r.PostFormValue("p_" + f.Name)
		v := strings.TrimSpace(f.Value)
		if f.Kind == fieldText {
			v = f.Value
		}
		if v == "" {
			continue
		}
		switch f.Kind {
		case fieldNumber:
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s is a whole number.", f.Name))
				continue
			}
			put(f.Name, n)
		case fieldBool:
			put(f.Name, v == "true")
		case fieldLines:
			var items []any
			for _, line := range strings.Split(strings.ReplaceAll(f.Value, "\r\n", "\n"), "\n") {
				if line = strings.TrimSpace(line); line == "" {
					continue
				}
				if !f.ItemInteger {
					items = append(items, line)
					continue
				}
				n, err := strconv.ParseInt(line, 10, 64)
				if err != nil {
					problems = append(problems, fmt.Sprintf("%s: each line is a whole number.", f.Name))
					break
				}
				items = append(items, n)
			}
			if items != nil {
				put(f.Name, items)
			}
		default:
			put(f.Name, v)
		}
	}
	return params, fields, problems
}

func (s *Server) showRun(w http.ResponseWriter, r *http.Request, d runData, code int) {
	s.show(w, r, "run", "Run "+d.Tool, "", d, code)
}

func (s *Server) runPage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Tools == nil {
		s.notFound(w, r)
		return
	}
	_, d, err := s.runTool(r.PathValue("tool"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	d.Connection = r.URL.Query().Get("connection")
	if id := r.URL.Query().Get("ran"); id != "" {
		ws, _ := sessionFrom(r.Context())
		e, ok := s.runs.get(id, ws.ID, s.cfg.Now())
		if !ok || e.Tool != d.Tool {
			d.Gone = true
		} else {
			s.fillRun(&d, e)
		}
	}
	s.showRun(w, r, d, http.StatusOK)
}

// fillRun puts a kept run on the page: the form as it was sent, and what
// came back.
func (s *Server) fillRun(d *runData, e runEntry) {
	d.Connection, d.DryRun, d.Problems = e.Connection, e.DryRun, e.Problems
	for i := range d.Fields {
		d.Fields[i].Value = e.Values[d.Fields[i].Name]
	}
	if !e.Ran {
		return
	}
	d.Ran, d.IsError = true, e.IsError
	var buf bytes.Buffer
	if json.Indent(&buf, e.Result, "", "  ") != nil {
		buf.Reset()
		buf.Write(e.Result)
	}
	d.Result = buf.String()
	d.Res = parseRunResult(e.Result)
	d.Stdout, d.Stderr, d.InlineBytes = d.Res.Stdout, d.Res.Stderr, len(d.Res.Stdout)
	if len(d.Res.Data) > 0 && string(d.Res.Data) != "null" {
		buf.Reset()
		if json.Indent(&buf, d.Res.Data, "", "  ") == nil {
			d.Data = buf.String()
		}
	}
	f := d.Res.Full
	if f == nil {
		return
	}
	if !s.cfg.Now().Before(f.Expires) {
		d.FullGone = true
		return
	}
	if f.StdoutBytes+f.StderrBytes > fullShowMax {
		return
	}
	var out, errOut strings.Builder
	okOut := s.readOutput(f.ID, "stdout", func(t string) error { out.WriteString(t); return nil }) == nil
	okErr := s.readOutput(f.ID, "stderr", func(t string) error { errOut.WriteString(t); return nil }) == nil
	if !okOut || !okErr {
		d.FullGone = true
		return
	}
	d.Stdout, d.Stderr, d.FullShown = out.String(), errOut.String(), true
}

// errOutputGone is a full output the gateway no longer has.
var errOutputGone = errors.New("full output is gone")

// readOutput reads a kept output page by page, handing each page's text to
// each.
func (s *Server) readOutput(id, stream string, each func(string) error) error {
	for off, n := 0, 0; ; n++ {
		raw, ok := s.cfg.Tools.ReadOutput(id, stream, off, 1<<20)
		if !ok {
			return errOutputGone
		}
		var p struct {
			Text       string `json:"text"`
			NextOffset int    `json:"next_offset"`
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return err
		}
		if err := each(p.Text); err != nil {
			return err
		}
		if p.NextOffset <= off || n > 1000 {
			return nil
		}
		off = p.NextOffset
	}
}

var unsafeFileChars = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// runOutput downloads the full output of one of this session's runs.
func (s *Server) runOutput(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	stream := r.URL.Query().Get("stream")
	if stream == "" {
		stream = "stdout"
	}
	ws, _ := sessionFrom(r.Context())
	e, ok := s.runs.hasOutput(id, ws.ID, s.cfg.Now())
	if s.cfg.Tools == nil || !ok || (stream != "stdout" && stream != "stderr") {
		s.notFound(w, r)
		return
	}
	// The first page says whether the gateway still has it, before any
	// header is sent.
	first, ok := s.cfg.Tools.ReadOutput(id, stream, 0, 1)
	if !ok || first == nil {
		s.notFound(w, r)
		return
	}
	name := unsafeFileChars.ReplaceAllString(e.Tool+"-"+e.Connection+"-"+stream, "_") + ".txt"
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	s.record(r, OutputRead, e.Connection, id, nil, "tool", e.Tool, "stream", stream)
	_ = s.readOutput(id, stream, func(t string) error {
		_, err := io.WriteString(w, t)
		return err
	})
}

// runToolNow runs the tool the way an agent's call would, as a token that
// reaches only the chosen connection, keeps what the agent would see, and
// sends the browser to it, so Back and Reload never run it again.
func (s *Server) runToolNow(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Tools == nil {
		s.notFound(w, r)
		return
	}
	_, d, err := s.runTool(r.PathValue("tool"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	ws, _ := sessionFrom(r.Context())
	e := runEntry{session: ws.ID, Tool: d.Tool, Connection: r.PostFormValue("connection"),
		DryRun: r.PostFormValue("dry_run") != "", Values: map[string]string{}}
	params, fields, problems := paramsFromForm(r, d.Fields)
	for _, f := range fields {
		if f.Value != "" {
			e.Values[f.Name] = f.Value
		}
	}
	if !slices.Contains(d.Connections, e.Connection) {
		problems = append(problems, "Choose a connection that offers this tool.")
	}
	if problems == nil {
		ctx, cancel := context.WithTimeout(r.Context(), runTimeout)
		defer cancel()
		who := audit.Actor{Name: audit.Owner, Kind: access.KindOwner, Via: audit.ViaWeb, Addr: addrFrom(r.Context())}
		isErr, res, err := s.cfg.Tools.RunAsOwner(ctx, who, d.Tool, e.Connection, params, e.DryRun)
		switch {
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(err, store.ErrNotFound):
			s.fail(w, r, err)
			return
		case err != nil:
			problems = []string{upperFirst(err.Error()) + "."}
		default:
			e.Ran, e.IsError, e.Result = true, isErr, res
		}
	}
	e.Problems = problems
	id := s.runs.put(e, s.cfg.Now())
	http.Redirect(w, r, "/run/"+url.PathEscape(d.Tool)+"?ran="+id, http.StatusSeeOther)
}
