package metrics

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/audit"
)

func events(m *Metrics) *audit.Log {
	return audit.NewLog(m.Handler(slog.NewJSONHandler(io.Discard, nil)))
}

func TestExposition(t *testing.T) {
	m := New("v1.2.3")
	m.AddGauge(Gauge{Name: "airlock_vault_sealed", Help: "1 while sealed.", Read: func() []Sample { return []Sample{{Value: 0}} }})
	m.AddGauge(Gauge{Name: "airlock_connection_blocked", Help: "1 per blocked connection.", Read: func() []Sample {
		return []Sample{{Labels: []string{"connection", "web-2"}, Value: 1}, {Labels: []string{"connection", "db-1"}, Value: 1}}
	}})
	a := events(m)
	agent, key := audit.Actor{Name: "secret-token-name", Kind: "agent"}, audit.Actor{Name: "laptop", Kind: "sshkey"}
	call := func(target string, ms int64, err error) {
		a.Record(audit.Event{Type: audit.ToolCall, Actor: agent, Target: target, Tool: "uptime", Err: err, Attrs: []any{"duration_ms", ms}})
	}
	call("web-1", 250, nil)
	call("web-1", 75000, errors.New("boom"))
	call("web-2", 1000, nil)
	a.Record(audit.Event{Type: audit.TunnelOpen, Actor: agent, Target: "web-1", Attrs: []any{"port", 8080}})
	a.Record(audit.Event{Type: audit.TunnelOpen, Actor: key, Target: "web-1", Err: errors.New("x"), Attrs: []any{"port", 22}})
	a.Record(audit.Event{Type: audit.TunnelClose, Actor: agent, Target: "web-1",
		Attrs: []any{"port", 8080, "bytes_up", int64(100), "bytes_down", int64(67108864), "reason", "closed"}})
	a.Record(audit.Event{Type: audit.SSHLogin, Actor: audit.Actor{Addr: "192.0.2.1"}})
	a.Record(audit.Event{Type: audit.ShellOpen, Actor: key, Target: "web-1", Attrs: []any{"mode", "shell", "recording", "rec_1"}})
	a.Record(audit.Event{Type: audit.ShellOpen, Actor: agent, Target: "web-1", Tool: "run_command", Err: errors.New("x"), Attrs: []any{"mode", "run_command"}})
	a.Record(audit.Event{Type: audit.AuthFailed, Actor: audit.Actor{Via: audit.ViaWeb, Addr: "192.0.2.1"}, Err: errors.New("wrong password"),
		Attrs: []any{"endpoint", "web", "factor", "password"}})
	a.Record(audit.Event{Type: audit.AuthFailed, Actor: audit.Actor{Via: audit.ViaMCP, Addr: "192.0.2.1"}, Err: errors.New("unknown"),
		Attrs: []any{"endpoint", "mcp"}})
	a.Record(audit.Event{Type: "token_create", Subject: "x"}) // not counted

	var b bytes.Buffer
	if err := m.Write(&b); err != nil {
		t.Fatal(err)
	}
	want := `# HELP airlock_auth_failures_total Refused credentials, by endpoint: web GUI sign-ins and re-authentications, unknown bearers on mcp, tunnel and shell.
# TYPE airlock_auth_failures_total counter
airlock_auth_failures_total{endpoint="mcp"} 1
airlock_auth_failures_total{endpoint="web"} 1
# HELP airlock_shells_total Shell sessions and commands by connection, kind (shell, exec, subsystem, run_command) and result.
# TYPE airlock_shells_total counter
airlock_shells_total{connection="web-1",kind="run_command",result="error"} 1
airlock_shells_total{connection="web-1",kind="shell",result="ok"} 1
# HELP airlock_ssh_logins_total Logins on the SSH endpoint by result.
# TYPE airlock_ssh_logins_total counter
airlock_ssh_logins_total{result="ok"} 1
# HELP airlock_tool_call_duration_seconds How long tool calls took, by tool.
# TYPE airlock_tool_call_duration_seconds histogram
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="0.1"} 0
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="0.5"} 1
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="1"} 2
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="5"} 2
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="10"} 2
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="30"} 2
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="60"} 2
airlock_tool_call_duration_seconds_bucket{tool="uptime",le="+Inf"} 3
airlock_tool_call_duration_seconds_sum{tool="uptime"} 76.25
airlock_tool_call_duration_seconds_count{tool="uptime"} 3
# HELP airlock_tool_calls_total Tool calls by tool, connection and result.
# TYPE airlock_tool_calls_total counter
airlock_tool_calls_total{connection="web-1",result="error",tool="uptime"} 1
airlock_tool_calls_total{connection="web-1",result="ok",tool="uptime"} 1
airlock_tool_calls_total{connection="web-2",result="ok",tool="uptime"} 1
# HELP airlock_tunnel_bytes_total Bytes carried by closed tunnels, by connection and direction (up is client to server).
# TYPE airlock_tunnel_bytes_total counter
airlock_tunnel_bytes_total{connection="web-1",direction="down"} 67108864
airlock_tunnel_bytes_total{connection="web-1",direction="up"} 100
# HELP airlock_tunnels_closed_total Tunnels closed by connection and reason.
# TYPE airlock_tunnels_closed_total counter
airlock_tunnels_closed_total{connection="web-1",reason="closed"} 1
# HELP airlock_tunnels_opened_total Tunnel opens by connection, kind (agent, owner, sshkey) and result.
# TYPE airlock_tunnels_opened_total counter
airlock_tunnels_opened_total{connection="web-1",kind="agent",result="ok"} 1
airlock_tunnels_opened_total{connection="web-1",kind="sshkey",result="error"} 1
# HELP airlock_build_info Always 1; the version is a label.
# TYPE airlock_build_info gauge
airlock_build_info{version="v1.2.3"} 1
# HELP airlock_connection_blocked 1 per blocked connection.
# TYPE airlock_connection_blocked gauge
airlock_connection_blocked{connection="db-1"} 1
airlock_connection_blocked{connection="web-2"} 1
# HELP airlock_vault_sealed 1 while sealed.
# TYPE airlock_vault_sealed gauge
airlock_vault_sealed 0
`
	if got := b.String(); got != want {
		t.Fatalf("exposition:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(b.String(), "secret-token-name") {
		t.Fatal("a token name is a label")
	}
}

func TestLabelEscaping(t *testing.T) {
	if got := renderLabels([]string{"z", "1", "a", "say \"hi\"\\\nbye"}); got != `a="say \"hi\"\\\nbye",z="1"` {
		t.Fatalf("renderLabels = %s", got)
	}
	if got := escapeHelp("a\\b\nc"); got != `a\\b\nc` {
		t.Fatalf("escapeHelp = %s", got)
	}
}

func TestHTTPHandler(t *testing.T) {
	m := New("test")
	get := func(h http.Handler, remote, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	loop := m.HTTPHandler(nil)
	if w := get(loop, "127.0.0.1:5000", "/metrics"); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain; version=0.0.4") ||
		!strings.Contains(w.Body.String(), `airlock_build_info{version="test"} 1`) {
		t.Fatalf("loopback scrape: %d %q\n%s", w.Code, w.Header(), w.Body)
	}
	if w := get(loop, "[::1]:5000", "/healthz"); w.Code != 200 || w.Body.String() != "ok\n" {
		t.Fatalf("healthz: %d %s", w.Code, w.Body)
	}
	if w := get(loop, "192.0.2.9:5000", "/metrics"); w.Code != http.StatusForbidden {
		t.Fatalf("non-loopback with no CIDRs: %d", w.Code)
	}
	nets := m.HTTPHandler([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")})
	if w := get(nets, "10.1.2.3:5000", "/metrics"); w.Code != 200 {
		t.Fatalf("allowed CIDR: %d", w.Code)
	}
	if w := get(nets, "127.0.0.1:5000", "/metrics"); w.Code != http.StatusForbidden {
		t.Fatalf("loopback outside the CIDRs: %d", w.Code)
	}
	if w := get(nets, "10.1.2.3:5000", "/"); w.Code != http.StatusNotFound {
		t.Fatalf("other paths: %d", w.Code)
	}
}

// Names a caller chose cannot grow a family without bound.
func TestSeriesBounded(t *testing.T) {
	m := New("test")
	for i := range maxSeries + 500 {
		m.Add(TunnelsOpened, 1, "connection", fmt.Sprintf("nope-%d", i), "kind", "agent", "result", "error")
	}
	if n := len(m.fams[TunnelsOpened].series); n != maxSeries+1 {
		t.Fatalf("%d series", n)
	}
	var b strings.Builder
	if err := m.Write(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `airlock_tunnels_opened_total{connection="_other",kind="_other",result="_other"} 500`) {
		t.Fatal("overflow series missing")
	}
}
