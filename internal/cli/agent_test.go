package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/gateway"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport/fake"
)

const agentTailDef = `{"name": "tail_log", "type": "shell", "description": "Last lines of a log.\nSecond line.",
 "params": {"type": "object", "additionalProperties": false, "required": ["log"], "properties": {
   "log": {"type": "string", "enum": ["app", "errors"], "description": "Which log."},
   "lines": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
   "follow": {"type": "boolean", "default": false},
   "words": {"type": "array", "items": {"type": "string", "pattern": "^[a-z]+$", "maxLength": 8}, "maxItems": 4}}},
 "args": ["{log}", "{lines}"], "fanout": true, "dry_run": {"args": ["--dry-run"]}, "tags": ["logs"]}`

const agentRestartDef = `{"name": "restart_app", "type": "shell", "description": "Restart the app.",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}, "writes": true}`

// agentHarness is a harness with a real gateway at /mcp, three
// connections, and an agent token "ops" (tag prod, tail_log only)
// stored as saved token "ops".
func agentHarness(t *testing.T) (h *harness, tr *fake.Transport, secret, mcpURL string) {
	t.Helper()
	h = newHarness(t)
	tr = &fake.Transport{RunFunc: func(_ context.Context, c store.Connection, req protocol.Request) (protocol.Response, error) {
		p, _ := json.Marshal(req.Params)
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID, Stdout: c.Name + " " + string(p) + "\n"}, nil
	}}
	gw := gateway.New(gateway.Config{Store: h.st, Transport: tr})
	t.Cleanup(gw.Close)
	h.tools.next = gw
	mux := http.NewServeMux()
	mux.Handle("/mcp", gw.Handler())
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	for name, def := range map[string]string{"tail_log": agentTailDef, "restart_app": agentRestartDef} {
		f := filepath.Join(h.dir, name+".json")
		body := filepath.Join(h.dir, name+".sh")
		for path, text := range map[string]string{f: def, body: "echo hi\n"} {
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		h.ok("script create "+name+" --type shell --def "+f+" --body "+body, "")
	}
	h.ok("credential create k1 --type ssh_key", "")
	for name, env := range map[string]string{"web-1": "prod", "web-2": "prod", "stage-1": "staging"} {
		h.ok("connection create "+name+" --host "+name+".example.com --user u --credential k1 --tag "+env+" --host-key-fingerprint "+h.fp, "")
	}
	_, secret, err := h.st.CreateToken(store.Token{Name: "ops", Kind: store.TokenAgent, Connections: store.Scope{Tags: []string{"prod"}}, Tools: store.Scope{Names: []string{"tail_log"}}})
	if err != nil {
		t.Fatal(err)
	}
	h.ok("token save ops --server "+srv.URL+" --token-stdin", secret+"\n")
	return h, tr, secret, srv.URL + "/mcp"
}

func TestAgentToolListShowTargets(t *testing.T) {
	h, _, _, _ := agentHarness(t)

	out := h.ok("tool list --token-name ops", "")
	if !strings.Contains(out, "tail_log") || strings.Contains(out, "restart_app") || strings.Contains(out, "list_targets") {
		t.Fatalf("agent tool list:\n%s", out)
	}
	if !strings.Contains(out, "Last lines of a log.") || strings.Contains(out, "Second line") {
		t.Fatalf("description column:\n%s", out)
	}
	if out := h.ok("tool list --token-name ops --target stage-1", ""); strings.Contains(out, "tail_log") {
		t.Fatalf("stage-1 is outside the token:\n%s", out)
	}
	var tools []map[string]any
	if err := json.Unmarshal([]byte(h.ok("--json tool list --token-name ops", "")), &tools); err != nil || len(tools) != 1 || tools[0]["inputSchema"] == nil {
		t.Fatalf("json tool list: %v %v", tools, err)
	}
	// The owner sees every script and built-in instead.
	if out := h.ok("tool list", ""); !strings.Contains(out, "restart_app") || !strings.Contains(out, "read_file") {
		t.Fatalf("owner tool list:\n%s", out)
	}

	out = h.ok("tool show tail_log --token-name ops", "")
	for _, w := range []string{"--log", "required", "one of app, errors", "--lines", "default 10", "string, repeatable",
		"Targets: web-1, web-2", "--dry-run", "airlock tool run tail_log --target TARGET -- --log LOG [options]"} {
		if !strings.Contains(out, w) {
			t.Errorf("tool show lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, "--target ") && strings.Contains(out, "  --targets") {
		t.Errorf("routing parameters listed as the tool's:\n%s", out)
	}
	h.fails("tool show restart_app --token-name ops", "", ExitNotFound, "no tool")
	h.fails("tool show tail_log", "", ExitUsage, "--token-name")

	out = h.ok("target list --token-name ops", "")
	if !strings.Contains(out, "web-1") || !strings.Contains(out, "prod") || !strings.Contains(out, "tail_log") || strings.Contains(out, "stage-1") {
		t.Fatalf("agent target list:\n%s", out)
	}
	if strings.Contains(out, "example.com") {
		t.Fatalf("a host name reached the agent's target list:\n%s", out)
	}
	if out := h.ok("target list --token-name ops --tag staging", ""); strings.Contains(out, "web-") {
		t.Fatalf("tag filter:\n%s", out)
	}
	if out := h.ok("target list", ""); !strings.Contains(out, "stage-1") {
		t.Fatalf("owner target list:\n%s", out)
	}
}

func TestAgentToolRun(t *testing.T) {
	h, tr, _, _ := agentHarness(t)

	// Options after -- take the schema's types.
	code, out, errs := h.runArgs([]string{"tool", "run", "tail_log", "--token-name", "ops", "--target", "web-1", "--",
		"--log", "errors", "--lines=5", "--follow", "--words", "a", "--words", "b"}, "")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.HasPrefix(out, "web-1 ") {
		t.Fatalf("stdout: %q", out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(out, "web-1 ")), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"log": "errors", "lines": 5.0, "follow": true, "words": []any{"a", "b"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("params %v, want %v", got, want)
	}
	if !strings.Contains(errs, "target web-1") || strings.Contains(errs, "using saved token") {
		t.Fatalf("stderr: %q", errs)
	}

	// A string parameter stays a string even when it looks like a number.
	h.fails("tool run tail_log --token-name ops --target web-1 -- --log 5", "", ExitError, "invalid_params")
	h.fails("tool run tail_log --token-name ops --target web-1 -- --lines many --log app", "", ExitUsage, "whole number")
	h.fails("tool run tail_log --token-name ops --target web-1 -- --nope 1", "", ExitUsage, "--log")
	h.fails("tool run tail_log --token-name ops --target web-1 -- --target web-2", "", ExitUsage, "before the --")
	h.fails("tool run tail_log --token-name ops --target web-1 -- log", "", ExitUsage, "--NAME VALUE")
	h.fails("tool run tail_log --token-name ops -- --log app", "", ExitUsage, "--target")
	h.fails("tool run tail_log --token-name ops --target web-1 --tag prod", "", ExitUsage, "not both")

	// Outside the token's scope.
	h.fails("tool run restart_app --token-name ops --target web-1", "", ExitNotFound, "no tool")
	h.fails("tool run tail_log --token-name ops --target stage-1 -- --log app", "", ExitNotFound, "unknown_target")

	// Fan-out by names and by tags; stdout carries only tool output.
	code, out, errs = h.run("tool run tail_log --token-name ops --target web-1 --target web-2 --param log=app", "")
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, "web-1 ") || !strings.Contains(out, "web-2 ") {
		t.Fatalf("fan-out by names: exit %d\n%s\n%s", code, out, errs)
	}
	if !strings.Contains(errs, "== web-1") || !strings.Contains(errs, "== web-2") || strings.Contains(out, "==") {
		t.Fatalf("fan-out headers belong on stderr:\n%s\n%s", out, errs)
	}
	code, out, _ = h.run("tool run tail_log --token-name ops --tag prod --dry-run --param log=app", "")
	if code != 0 || !strings.Contains(out, "web-1 ") || !strings.Contains(out, "web-2 ") || strings.Contains(out, "stage-1") {
		t.Fatalf("fan-out by tag: exit %d\n%s", code, out)
	}
	if calls := tr.Calls(); !calls[len(calls)-1].Request.DryRun {
		t.Fatal("--dry-run did not reach the tool")
	}

	// A failing tool is exit 1, with its output still printed.
	tr.RunFunc = func(_ context.Context, _ store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID, ExitCode: 3, Stdout: "partial\n"}, nil
	}
	code, out, errs = h.run("tool run tail_log --token-name ops --target web-1 --param log=app", "")
	if code != ExitError || out != "partial\n" || !strings.Contains(errs, "exit 3") {
		t.Fatalf("failing tool: exit %d %q %q", code, out, errs)
	}

	// The owner path still works, and takes the options too.
	tr.RunFunc = nil
	h.ok("tool run tail_log --target web-1 -- --log app --lines 5", "")
	h.ok("tool run tail_log --connection stage-1 --param log=app", "")
	h.fails("tool run tail_log --target web-1 --target web-2 --param log=app", "", ExitUsage, "one connection")
	h.fails("tool run tail_log --param log=app", "", ExitUsage, "--connection")
}

// TestAgentCLIMatchesMCP calls the same tool through an MCP client and
// through the CLI: --json prints the gateway's result unchanged.
func TestAgentCLIMatchesMCP(t *testing.T) {
	h, _, secret, mcpURL := agentHarness(t)
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil)
	cs, err := c.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: mcpURL,
		HTTPClient: &http.Client{Transport: bearerTransport{token: secret, next: http.DefaultTransport}}, MaxRetries: -1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	for _, tc := range []struct {
		cli  string
		args map[string]any
	}{
		{"tool run tail_log --token-name ops --target web-1 -- --log errors --lines 7", map[string]any{"target": "web-1", "log": "errors", "lines": 7}},
		{"tool run tail_log --token-name ops --target web-1 --target web-2 --dry-run -- --log app", map[string]any{"targets": []string{"web-1", "web-2"}, "log": "app", "dry_run": true}},
		{"tool run tail_log --token-name ops --tag prod -- --log app", map[string]any{"tags": []any{"prod"}, "log": "app"}},
		{"tool run tail_log --token-name ops --target web-1 -- --lines 500 --log app", map[string]any{"target": "web-1", "log": "app", "lines": 500}},
	} {
		res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "tail_log", Arguments: tc.args})
		if err != nil {
			t.Fatal(err)
		}
		var viaMCP, viaCLI any
		if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &viaMCP); err != nil {
			t.Fatal(err)
		}
		code, out, errs := h.run("--json "+tc.cli, "")
		if (code != 0) != res.IsError {
			t.Errorf("%s: exit %d, MCP isError %v (%s)", tc.cli, code, res.IsError, errs)
		}
		if err := json.Unmarshal([]byte(out), &viaCLI); err != nil {
			t.Fatalf("%s: %v\n%s", tc.cli, err, out)
		}
		if !reflect.DeepEqual(viaMCP, viaCLI) {
			t.Errorf("%s:\nMCP %v\nCLI %v", tc.cli, viaMCP, viaCLI)
		}
	}
	var targets any
	res, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "list_targets", Arguments: map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &targets)
	var viaCLI any
	if err := json.Unmarshal([]byte(h.ok("--json target list --token-name ops", "")), &viaCLI); err != nil || !reflect.DeepEqual(targets, viaCLI) {
		t.Errorf("list_targets: MCP %v, CLI %v (%v)", targets, viaCLI, err)
	}
}

// TestAgentCredentialRule: --token-name wins; a session wins over the
// folder's saved token; logged out, the folder's saved token is used, quietly.
func TestAgentCredentialRule(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	h.wd = h.dir
	h.ok("use ops --no-mcp", "")
	if out := h.ok("tool list", ""); !strings.Contains(out, "restart_app") {
		t.Fatalf("logged in, the owner's list is expected:\n%s", out)
	}
	h.ok("logout", "")
	code, out, errs := h.run("tool list", "")
	if code != 0 || !strings.Contains(out, "tail_log") || strings.Contains(out, "restart_app") || strings.Contains(errs, "using saved token") {
		t.Fatalf("logged out: exit %d\n%s\n%s", code, out, errs)
	}
	h.wantComplete([]string{"tail_log"}, "tool", "run", "")
	h.wantComplete([]string{"web-1", "web-2"}, "tool", "run", "tail_log", "--target", "")
	h.ok("tool run tail_log --target web-1 -- --log app", "")
	h.wd = ""
	h.fails("tool list", "", ExitError, "not logged in")
}

// Output too big to return is kept; tool run says so, and tool output
// reads it back, as an agent (read_output over MCP) and as the owner (the
// API).
func TestToolOutput(t *testing.T) {
	h, tr, _, _ := agentHarness(t)
	big := strings.Repeat("0123456789abcdef", 100_000) + "end\n" // ~1.5 MiB, over the 1 MiB inline cap
	tr.RunFunc = func(_ context.Context, _ store.Connection, req protocol.Request) (protocol.Response, error) {
		return protocol.Response{V: protocol.Version, OK: true, RequestID: req.RequestID, Stdout: big, Stderr: "warned\n"}, nil
	}
	idRe := regexp.MustCompile(`airlock tool output (out_[0-9a-f]{32}) --all`)
	for _, who := range []string{" --token-name ops", ""} {
		code, out, errs := h.run("tool run tail_log"+who+" --target web-1 -- --log app", "")
		m := idRe.FindStringSubmatch(errs)
		if code != 0 || m == nil || out != big[:1<<20]+"\n" || !strings.Contains(errs, "output truncated") {
			t.Fatalf("tool run%s: exit %d, %d bytes, stderr %q", who, code, len(out), errs)
		}
		if got := h.ok("tool output "+m[1]+who+" --all", ""); got != big {
			t.Fatalf("tool output%s --all: %d bytes, want %d", who, len(got), len(big))
		}
		code, out, errs = h.run("tool output "+m[1]+who+" --length 100 --offset 16", "")
		if code != 0 || out != big[16:116] || !strings.Contains(errs, "next: --offset 116") {
			t.Fatalf("one page%s: %q %q", who, out, errs)
		}
		if got := h.ok("tool output "+m[1]+who+" --stream stderr", ""); got != "warned\n" {
			t.Fatalf("stderr%s: %q", who, got)
		}
		h.fails("tool output out_00000000000000000000000000000000"+who, "", ExitNotFound, "")
		h.fails("tool output "+m[1]+who+" --stream both", "", ExitUsage, "--stream")
	}
	// tool list and completion leave read_output to tool output.
	if out := h.ok("tool list --token-name ops", ""); strings.Contains(out, "read_output") {
		t.Fatalf("tool list shows read_output:\n%s", out)
	}
}
