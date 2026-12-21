// Package metrics serves Prometheus text-format metrics for airlockd.
//
// Counters come from the audit stream: Handler sits in the audit logger
// and counts tool calls, tunnels, shells and logins from the records it sees, so
// nothing else has to call into this package. Gauges are read when
// scraped. Labels carry connection and tool names, never token names or
// anything else from a credential.
package metrics

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/jlrickert/airlock/internal/audit"
)

// DurationBuckets are the tool call duration histogram's bounds, in
// seconds.
var DurationBuckets = []float64{0.1, 0.5, 1, 5, 10, 30, 60}

// Families counted from audit records.
const (
	ToolCalls     = "airlock_tool_calls_total"
	ToolDuration  = "airlock_tool_call_duration_seconds"
	TunnelsOpened = "airlock_tunnels_opened_total"
	TunnelsClosed = "airlock_tunnels_closed_total"
	TunnelBytes   = "airlock_tunnel_bytes_total"
	SSHLogins     = "airlock_ssh_logins_total"
	Shells        = "airlock_shells_total"
	AuthFailures  = "airlock_auth_failures_total"
)

var counted = []family{
	{name: ToolCalls, typ: "counter", help: "Tool calls by tool, connection and result."},
	{name: ToolDuration, typ: "histogram", help: "How long tool calls took, by tool."},
	{name: TunnelsOpened, typ: "counter", help: "Tunnel opens by connection, kind (agent, owner, sshkey) and result."},
	{name: TunnelsClosed, typ: "counter", help: "Tunnels closed by connection and reason."},
	{name: TunnelBytes, typ: "counter", help: "Bytes carried by closed tunnels, by connection and direction (up is client to server)."},
	{name: Shells, typ: "counter", help: "Shell sessions and commands by connection, kind (shell, exec, subsystem, run_command) and result."},
	{name: SSHLogins, typ: "counter", help: "Logins on the SSH endpoint by result."},
	{name: AuthFailures, typ: "counter", help: "Refused credentials, by endpoint: web GUI sign-ins and re-authentications, unknown bearers on mcp, tunnel and shell."},
}

// Sample is one gauge value. Labels are name, value pairs.
type Sample struct {
	Labels []string
	Value  float64
}

// Gauge is read on every scrape.
type Gauge struct {
	Name, Help string
	Read       func() []Sample
}

// Metrics holds the counters and the gauges to read.
type Metrics struct {
	mu   sync.Mutex
	fams map[string]*family

	gaugeMu sync.Mutex
	gauges  []Gauge
}

type family struct {
	name, typ, help string
	series          map[string]*series
}

type series struct {
	labels  string // rendered, without braces: a="1",b="2"
	value   float64
	buckets []uint64 // histogram: counts per bound, not cumulative
	sum     float64
	count   uint64
}

// New returns Metrics with the audit-counted families declared and a
// build-info gauge for version.
func New(version string) *Metrics {
	m := &Metrics{fams: map[string]*family{}}
	for _, f := range counted {
		m.fams[f.name] = &family{name: f.name, typ: f.typ, help: f.help, series: map[string]*series{}}
	}
	m.AddGauge(Gauge{Name: "airlock_build_info", Help: "Always 1; the version is a label.",
		Read: func() []Sample { return []Sample{{Labels: []string{"version", version}, Value: 1}} }})
	return m
}

// AddGauge adds a gauge read on each scrape.
func (m *Metrics) AddGauge(g Gauge) {
	m.gaugeMu.Lock()
	defer m.gaugeMu.Unlock()
	m.gauges = append(m.gauges, g)
}

// maxSeries bounds a family's series. Label values such as a connection
// name can come from a caller (a tunnel to a connection that does not
// exist), so past the bound new label sets share one series whose values
// are all Other.
const maxSeries = 1000

// Other is every label value of the series that label sets past maxSeries
// share.
const Other = "_other"

func (m *Metrics) get(name string, labels []string) *series {
	f := m.fams[name]
	key := renderLabels(labels)
	s, ok := f.series[key]
	if !ok && len(f.series) >= maxSeries {
		other := slices.Clone(labels)
		for i := 1; i < len(other); i += 2 {
			other[i] = Other
		}
		key = renderLabels(other)
		s, ok = f.series[key]
	}
	if !ok {
		s = &series{labels: key}
		if f.typ == "histogram" {
			s.buckets = make([]uint64, len(DurationBuckets))
		}
		f.series[key] = s
	}
	return s
}

// Add adds v to a counter family's series.
func (m *Metrics) Add(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.get(name, labels).value += v
}

// Observe records v in a histogram family's series.
func (m *Metrics) Observe(name string, v float64, labels ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.get(name, labels)
	if i, ok := slices.BinarySearch(DurationBuckets, v); ok || i < len(DurationBuckets) {
		s.buckets[i]++
	}
	s.sum += v
	s.count++
}

// record counts one audit record, by its event type.
func (m *Metrics) record(typ string, attrs map[string]slog.Value) {
	str := func(k string) string {
		if v, ok := attrs[k]; ok {
			return v.String()
		}
		return ""
	}
	num := func(k string) float64 {
		v, ok := attrs[k]
		if !ok {
			return 0
		}
		switch v.Kind() {
		case slog.KindInt64:
			return float64(v.Int64())
		case slog.KindUint64:
			return float64(v.Uint64())
		case slog.KindFloat64:
			return v.Float64()
		}
		f, _ := strconv.ParseFloat(v.String(), 64)
		return f
	}
	result := func() string {
		if v, ok := attrs[audit.KeyOK]; ok && v.Kind() == slog.KindBool && v.Bool() {
			return "ok"
		}
		return "error"
	}
	conn := str(audit.KeyTarget)
	switch typ {
	case audit.ToolCall:
		m.Add(ToolCalls, 1, "tool", str(audit.KeyTool), "connection", conn, "result", result())
		m.Observe(ToolDuration, num("duration_ms")/1000, "tool", str(audit.KeyTool))
	case audit.TunnelOpen:
		m.Add(TunnelsOpened, 1, "connection", conn, "kind", str(audit.KeyActorKind), "result", result())
	case audit.TunnelClose:
		m.Add(TunnelsClosed, 1, "connection", conn, "reason", str("reason"))
		m.Add(TunnelBytes, num("bytes_up"), "connection", conn, "direction", "up")
		m.Add(TunnelBytes, num("bytes_down"), "connection", conn, "direction", "down")
	case audit.ShellOpen:
		m.Add(Shells, 1, "connection", conn, "kind", str("mode"), "result", result())
	case audit.SSHLogin:
		m.Add(SSHLogins, 1, "result", result())
	case audit.AuthFailed:
		m.Add(AuthFailures, 1, "endpoint", str("endpoint"))
	}
}

// Handler returns a slog handler that counts the records it sees and
// passes them to next.
func (m *Metrics) Handler(next slog.Handler) slog.Handler { return &handler{m: m, next: next} }

type handler struct {
	m    *Metrics
	next slog.Handler
}

func (h *handler) Enabled(ctx context.Context, l slog.Level) bool { return h.next.Enabled(ctx, l) }

func (h *handler) Handle(ctx context.Context, rec slog.Record) error {
	attrs := make(map[string]slog.Value, rec.NumAttrs())
	rec.Attrs(func(a slog.Attr) bool {
		attrs[a.Key] = a.Value.Resolve()
		return true
	})
	h.m.record(rec.Message, attrs)
	return h.next.Handle(ctx, rec)
}

func (h *handler) WithAttrs(as []slog.Attr) slog.Handler {
	return &handler{m: h.m, next: h.next.WithAttrs(as)}
}

func (h *handler) WithGroup(name string) slog.Handler {
	return &handler{m: h.m, next: h.next.WithGroup(name)}
}

// Write writes every family in the Prometheus text format, version 0.0.4.
func (m *Metrics) Write(w io.Writer) error {
	var b strings.Builder
	m.mu.Lock()
	names := make([]string, 0, len(m.fams))
	for n := range m.fams {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		writeFamily(&b, m.fams[n])
	}
	m.mu.Unlock()

	m.gaugeMu.Lock()
	gauges := slices.Clone(m.gauges)
	m.gaugeMu.Unlock()
	slices.SortFunc(gauges, func(a, b Gauge) int { return strings.Compare(a.Name, b.Name) })
	for _, g := range gauges {
		f := &family{name: g.Name, typ: "gauge", help: g.Help, series: map[string]*series{}}
		for _, s := range g.Read() {
			k := renderLabels(s.Labels)
			f.series[k] = &series{labels: k, value: s.Value}
		}
		writeFamily(&b, f)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeFamily(b *strings.Builder, f *family) {
	b.WriteString("# HELP " + f.name + " " + escapeHelp(f.help) + "\n")
	b.WriteString("# TYPE " + f.name + " " + f.typ + "\n")
	keys := make([]string, 0, len(f.series))
	for k := range f.series {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		s := f.series[k]
		if f.typ != "histogram" {
			b.WriteString(f.name + braces(s.labels) + " " + formatValue(s.value) + "\n")
			continue
		}
		var cum uint64
		for i, le := range DurationBuckets {
			cum += s.buckets[i]
			b.WriteString(f.name + "_bucket" + braces(join(s.labels, `le="`+formatValue(le)+`"`)) + " " + strconv.FormatUint(cum, 10) + "\n")
		}
		b.WriteString(f.name + "_bucket" + braces(join(s.labels, `le="+Inf"`)) + " " + strconv.FormatUint(s.count, 10) + "\n")
		b.WriteString(f.name + "_sum" + braces(s.labels) + " " + formatValue(s.sum) + "\n")
		b.WriteString(f.name + "_count" + braces(s.labels) + " " + strconv.FormatUint(s.count, 10) + "\n")
	}
}

// renderLabels renders name, value pairs sorted by name.
func renderLabels(pairs []string) string {
	type kv struct{ k, v string }
	var l []kv
	for i := 0; i+1 < len(pairs); i += 2 {
		l = append(l, kv{pairs[i], pairs[i+1]})
	}
	slices.SortFunc(l, func(a, b kv) int { return strings.Compare(a.k, b.k) })
	parts := make([]string, len(l))
	for i, p := range l {
		parts[i] = p.k + `="` + escapeLabel(p.v) + `"`
	}
	return strings.Join(parts, ",")
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "," + b
}

func braces(labels string) string {
	if labels == "" {
		return ""
	}
	return "{" + labels + "}"
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
var helpEscaper = strings.NewReplacer(`\`, `\\`, "\n", `\n`)

func escapeLabel(s string) string { return labelEscaper.Replace(s) }
func escapeHelp(s string) string  { return helpEscaper.Replace(s) }

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// HTTPHandler serves GET /metrics and GET /healthz to addresses in
// allowed; with none, loopback only.
func (m *Metrics) HTTPHandler(allowed []netip.Prefix) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_ = m.Write(w)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok\n")
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !addrAllowed(r.RemoteAddr, allowed) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func addrAllowed(remote string, allowed []netip.Prefix) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	a = a.Unmap()
	if len(allowed) == 0 {
		return a.IsLoopback()
	}
	for _, p := range allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
