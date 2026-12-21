package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

func readFileT(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// mcpServer reads one server entry out of a .mcp.json.
func mcpServer(t *testing.T, path, name string) map[string]any {
	t.Helper()
	var doc struct {
		Servers map[string]map[string]any `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(readFileT(t, path)), &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc.Servers[name]
}

func useHarness(t *testing.T) (h *harness, agent, project string) {
	t.Helper()
	h = newHarness(t)
	_, agent, err := h.st.CreateToken(store.Token{Name: "acme", Kind: store.TokenAgent, Tools: store.Scope{All: true}})
	if err != nil {
		t.Fatal(err)
	}
	h.ok("token save acme --token-stdin --server https://airlock.example.com", agent+"\n")
	h.ok("token save other --token-stdin --server https://other.example.com:8443/", agent+"\n")
	project = filepath.Join(h.dir, "work", "acme")
	if err := os.MkdirAll(filepath.Join(project, "src", "pkg"), 0o700); err != nil {
		t.Fatal(err)
	}
	h.wd = project
	return h, agent, project
}

func TestUseProject(t *testing.T) {
	h, agent, project := useHarness(t)
	pfPath, mcpPath := filepath.Join(project, ".airlock.json"), filepath.Join(project, ".mcp.json")
	want := `{"Authorization":"Bearer ` + agent + `"}` + "\n"

	h.fails("use nobody", "", ExitNotFound, "no token saved")
	h.fails("use ../x", "", ExitUsage, "must match")
	h.fails("use acme other", "", ExitUsage, "one token name")
	if _, err := os.Stat(pfPath); !os.IsNotExist(err) {
		t.Fatalf("a refused use wrote %s: %v", pfPath, err)
	}

	// An empty folder gets both files.
	code, out, errs := h.run("use acme", "")
	if code != 0 || out != "" || !strings.Contains(errs, pfPath) || !strings.Contains(errs, mcpPath) {
		t.Fatalf("use acme: exit %d out %q err %q", code, out, errs)
	}
	var pf ProjectFile
	if err := json.Unmarshal([]byte(readFileT(t, pfPath)), &pf); err != nil || pf != (ProjectFile{URL: "https://airlock.example.com/mcp", Token: "acme"}) {
		t.Fatalf("project file = %+v (%v)", pf, err)
	}
	srv := mcpServer(t, mcpPath, "airlock")
	if srv["type"] != "http" || srv["url"] != "https://airlock.example.com/mcp" || srv["headersHelper"] != "airlock mcp headers" {
		t.Fatalf("mcp entry = %v", srv)
	}
	for _, p := range []string{pfPath, mcpPath} {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v", p, st, err)
		}
	}
	if out := h.ok("mcp headers", ""); out != want {
		t.Fatalf("headers after use = %q", out)
	}

	// Running it again changes nothing in .mcp.json, byte for byte.
	before := readFileT(t, mcpPath)
	if _, _, errs := h.run("use acme", ""); !strings.Contains(errs, "already has the airlock server") {
		t.Fatalf("second use: %q", errs)
	}
	if readFileT(t, mcpPath) != before {
		t.Fatal(".mcp.json rewritten by an unchanged use")
	}

	// From a subfolder the nearest project file is updated, not a new one made.
	h.wd = filepath.Join(project, "src", "pkg")
	h.ok("use other", "")
	if _, err := os.Stat(filepath.Join(h.wd, ".airlock.json")); !os.IsNotExist(err) {
		t.Fatalf("a second project file appeared: %v", err)
	}
	if err := json.Unmarshal([]byte(readFileT(t, pfPath)), &pf); err != nil || pf != (ProjectFile{URL: "https://other.example.com:8443/mcp", Token: "other"}) {
		t.Fatalf("project file after switch = %+v (%v)", pf, err)
	}
	if srv := mcpServer(t, mcpPath, "airlock"); srv["url"] != "https://other.example.com:8443/mcp" {
		t.Fatalf("mcp entry after switch = %v", srv)
	}
	if out := h.ok("mcp headers", ""); out != want {
		t.Fatalf("headers after switch = %q", out)
	}
}

func TestUseKeepsMCPFile(t *testing.T) {
	h, _, project := useHarness(t)
	mcpPath := filepath.Join(project, ".mcp.json")
	h.file("work/acme/.mcp.json", `{
  "note": "a < b & c",
  "mcpServers": {
    "zeta": {"command": "zeta", "args": ["--x"]},
    "airlock": {"type": "http", "url": "https://old.example.com/mcp", "headersHelper": "old", "timeout": 5}
  }
}`)
	h.file("work/acme/.airlock.json", `{"url":"https://old.example.com/mcp","token":"gone","team":"ops"}`)
	h.ok("use acme", "")

	var doc map[string]json.RawMessage
	raw := readFileT(t, mcpPath)
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	if string(doc["note"]) != `"a < b & c"` || !strings.Contains(raw, "a < b & c") {
		t.Fatalf("top-level key changed: %s", raw)
	}
	if z := mcpServer(t, mcpPath, "zeta"); z["command"] != "zeta" || fmt.Sprint(z["args"]) != "[--x]" {
		t.Fatalf("other server changed: %v", z)
	}
	srv := mcpServer(t, mcpPath, "airlock")
	if srv["url"] != "https://airlock.example.com/mcp" || srv["headersHelper"] != "airlock mcp headers" || srv["timeout"] != float64(5) {
		t.Fatalf("airlock entry = %v", srv)
	}
	if pf := readFileT(t, filepath.Join(project, ".airlock.json")); !strings.Contains(pf, `"team": "ops"`) || !strings.Contains(pf, `"token": "acme"`) {
		t.Fatalf("project file lost a key: %s", pf)
	}

	// --no-mcp leaves the file alone; --mcp-name adds another entry.
	before := readFileT(t, mcpPath)
	h.ok("use other --no-mcp", "")
	if readFileT(t, mcpPath) != before {
		t.Fatal("--no-mcp touched .mcp.json")
	}
	h.ok("use other --mcp-name gateway", "")
	if srv := mcpServer(t, mcpPath, "gateway"); srv["url"] != "https://other.example.com:8443/mcp" {
		t.Fatalf("named entry = %v", srv)
	}
	if srv := mcpServer(t, mcpPath, "airlock"); srv["url"] != "https://airlock.example.com/mcp" {
		t.Fatalf("airlock entry changed by --mcp-name: %v", srv)
	}
	h.fails("use other --mcp-name Bad/Name", "", ExitUsage, "--mcp-name")

	// A .mcp.json that does not parse stops the command before anything is written.
	h.file("work/acme/.mcp.json", `{"mcpServers": [`)
	pfBefore := readFileT(t, filepath.Join(project, ".airlock.json"))
	h.fails("use acme", "", ExitError, "--no-mcp")
	if readFileT(t, mcpPath) != `{"mcpServers": [` || readFileT(t, filepath.Join(project, ".airlock.json")) != pfBefore {
		t.Fatal("a failed use changed a file")
	}
	h.ok("use acme --no-mcp", "")

	// A project file that does not parse is replaced.
	h.file("work/acme/.airlock.json", `{not json`)
	h.ok("use acme --no-mcp", "")
	if pf := readFileT(t, filepath.Join(project, ".airlock.json")); !strings.Contains(pf, `"token": "acme"`) {
		t.Fatalf("project file = %s", pf)
	}
}

func TestUseGlobalAndShow(t *testing.T) {
	h, agent, project := useHarness(t)
	want := `{"Authorization":"Bearer ` + agent + `"}` + "\n"
	show := func() useView {
		t.Helper()
		var v useView
		if err := json.Unmarshal([]byte(h.ok("use --json", "")), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}

	if v := show(); v.Project != nil || v.Default != "" || v.Active != nil {
		t.Fatalf("empty state = %+v", v)
	}
	if out := h.ok("use", ""); !strings.Contains(out, "project:  none") || !strings.Contains(out, "in use:   none") {
		t.Fatalf("use = %s", out)
	}
	h.fails("mcp headers", "", ExitError, "no .airlock.json")
	h.fails("use --global", "", ExitUsage, "needs a token name")
	h.fails("use --unset", "", ExitUsage, "--global")
	h.fails("use acme --global --unset", "", ExitUsage, "no token name")
	h.fails("use nobody --global", "", ExitNotFound, "no token saved")

	// The default applies where no project file is found, and writes no project file.
	h.ok("use acme --global", "")
	if _, err := os.Stat(filepath.Join(project, ".airlock.json")); !os.IsNotExist(err) {
		t.Fatalf("--global wrote a project file: %v", err)
	}
	if out := h.ok("mcp headers", ""); out != want {
		t.Fatalf("headers from the default = %q", out)
	}
	if v := show(); v.Default != "acme" || v.Active == nil || v.Active.Token != "acme" || v.Active.Source != "the default token" {
		t.Fatalf("with default = %+v", v)
	}
	// The MCP client's URL still has to match the default saved token's server.
	h.env = map[string]string{"CLAUDE_CODE_MCP_SERVER_URL": "https://evil.example.net/mcp"}
	h.fails("mcp headers", "", ExitError, "refusing to send its token")
	h.env = nil

	// Logging in again keeps the default.
	h.ok("login --server "+h.url+" --token-stdin", h.owner+"\n")
	if v := show(); v.Default != "acme" {
		t.Fatalf("login dropped the default: %+v", v)
	}

	// A project file beats the default; --token-name beats both.
	h.ok("use other", "")
	v := show()
	if v.Project == nil || v.Project.Token != "other" || v.Active.Token != "other" || v.Active.Source != v.Project.Path {
		t.Fatalf("with project = %+v", v)
	}
	if out := h.ok("use", ""); !strings.Contains(out, "project:  other") || !strings.Contains(out, "default:  acme") {
		t.Fatalf("use = %s", out)
	}
	h.env = map[string]string{"CLAUDE_CODE_MCP_SERVER_URL": "https://airlock.example.com/mcp"}
	h.fails("mcp headers", "", ExitError, "refusing to send its token") // other, not the default
	h.ok("mcp headers --token-name acme", "")
	h.env = nil

	// A broken project file is an error, not a fall-through to the default.
	h.file("work/acme/.airlock.json", `{"token":"acme"}`)
	h.fails("mcp headers", "", ExitError, `needs both "url" and "token"`)
	if v := show(); v.Project == nil || v.Project.Error == "" || v.Active != nil {
		t.Fatalf("broken project = %+v", v)
	}

	h.ok("use --global --unset", "")
	if v := show(); v.Default != "" {
		t.Fatalf("after unset = %+v", v)
	}

	h.wantComplete([]string{"acme", "other"}, "use", "")
	h.wantComplete([]string{"other"}, "use", "o")
}

// Without a session, tunnel uses the chosen saved token; with one, it keeps
// using the session.
func TestUseFallbackForTunnel(t *testing.T) {
	h := newHarness(t)
	_, port := tunnelServer(t, h, nil)
	secret := h.ok(fmt.Sprintf("token create ci --connection web-1 --tunnel-port %d", port), "")
	h.ok("token save ci --token-stdin --server "+h.url, secret)
	h.wd = h.dir
	h.ok("use ci --global", "")
	open := fmt.Sprintf("tunnel open web-1 --port %d --stdio", port)

	// Logged in: the session is used, and nothing is said about a saved token.
	code, out, errs := h.run(open, "ping")
	if code != 0 || out != "ping|4" || strings.Contains(errs, "using saved token") {
		t.Fatalf("tunnel with a session: exit %d out %q err %q", code, out, errs)
	}

	h.ok("logout", "")
	code, out, errs = h.run(open, "ping")
	if code != 0 || out != "ping|4" || !strings.Contains(errs, "using saved token ci (from the default token)") {
		t.Fatalf("tunnel from the default saved token: exit %d out %q err %q", code, out, errs)
	}
	h.ok("use ci --no-mcp", "")
	code, _, errs = h.run(open, "ping")
	if code != 0 || !strings.Contains(errs, "using saved token ci (from "+filepath.Join(h.dir, ".airlock.json")+")") {
		t.Fatalf("tunnel from the project saved token: exit %d err %q", code, errs)
	}

	// Nothing chosen and no session: the usual hint.
	if err := os.Remove(filepath.Join(h.dir, ".airlock.json")); err != nil {
		t.Fatal(err)
	}
	h.ok("use --global --unset", "")
	h.fails(open, "", ExitError, "not logged in")
}

// Without a session, shell uses the chosen saved token; with one, it keeps
// using the session.
func TestUseFallbackForShell(t *testing.T) {
	h := newHarness(t)
	shellServer(t, h)
	secret := h.ok("token create ci --connection web-1 --all-tools --shell", "")
	h.ok("token save ci --token-stdin --server "+h.url, secret)
	h.wd = h.dir
	h.ok("use ci --global", "")
	shell := func() (int, string, string) {
		t.Helper()
		return h.runArgs([]string{"shell", "web-1", "--", "id"}, "")
	}

	// Logged in: the session is used, and nothing is said about a saved token.
	code, out, errs := shell()
	if code != 3 || out != "ran: id pty=false\n" || strings.Contains(errs, "using saved token") {
		t.Fatalf("shell with a session: exit %d out %q err %q", code, out, errs)
	}

	h.ok("logout", "")
	code, out, errs = shell()
	if code != 3 || out != "ran: id pty=false\n" || !strings.Contains(errs, "using saved token ci (from the default token)") {
		t.Fatalf("shell from the default saved token: exit %d out %q err %q", code, out, errs)
	}
	h.ok("use ci --no-mcp", "")
	code, _, errs = shell()
	if code != 3 || !strings.Contains(errs, "using saved token ci (from "+filepath.Join(h.dir, ".airlock.json")+")") {
		t.Fatalf("shell from the project saved token: exit %d err %q", code, errs)
	}

	// Nothing chosen and no session: the usual hint.
	if err := os.Remove(filepath.Join(h.dir, ".airlock.json")); err != nil {
		t.Fatal(err)
	}
	h.ok("use --global --unset", "")
	h.fails("shell web-1 -- id", "", ExitError, "not logged in")
}
