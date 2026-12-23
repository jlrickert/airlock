//go:build integration

package itest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"
)

// TestIntegration runs in order: each step leaves the stack as the next
// expects, and the footprint checks at the end cover everything before.
func TestIntegration(t *testing.T) {
	// Homes as the images and the seed left them, before any tool ran.
	before := map[string][]string{"web-1": homeListing(t, "web-1"), "web-2": homeListing(t, "web-2")}

	t.Run("tools end to end", testEndToEnd)
	t.Run("runner mode none", testNoRunner)
	t.Run("live catalog", testLiveCatalog)
	t.Run("allow and deny by tag and by name", testAllowDeny)
	t.Run("tampered runner is replaced", testTamperedRunner)
	t.Run("stale ephemeral folder is swept", testStaleSweep)
	t.Run("rejected login blocks once", testBlockedOnce)
	t.Run("full output and paging", testFullOutput)
	t.Run("connection secrets reach scripts and never the agent", testSecrets)
	t.Run("agent sees no connection details", testNoLeaks)
	t.Run("web GUI sign-in", testWebSignIn)
	t.Run("mcp headers from a saved token", testMCPHeaders)
	t.Run("device login approved in the GUI", testDeviceLogin)
	t.Run("tunnels over HTTPS", testTunnels)
	t.Run("ssh tunnel endpoint", testSSHEndpoint)
	t.Run("postgres dump and restore through tunnels", testPostgres)
	t.Run("tunnel services: ports, sockets and script streams", testServices)
	t.Run("tunnel lanes and per-service limits", testTunnelLanes)
	t.Run("GUI: tunnels page shows sessions by way in", testTunnelsPage)
	t.Run("databases: agents and their tables", testDatabases)
	t.Run("shells, commands and recordings", testShells)
	t.Run("certificate logins", testCertificates)
	t.Run("GUI: ssh endpoint switches", testGUISwitches)
	t.Run("GUI: connection filters", testConnectionFilters)
	t.Run("dev agent shell holds only its token", testAgentShell)
	t.Run("a token is saved, used, seen in the GUI and revoked", testTokenUse)
	t.Run("operations: metrics, status, backup", testOperations)
	t.Run("footprint", func(t *testing.T) { testFootprint(t, before) })
}

func testEndToEnd(t *testing.T) {
	a := connectAgent(t)
	got := a.tools()
	for _, want := range []string{"disk_report", "list_dir", "list_targets", "read_file", "tail_file", "tail_log", "uptime"} {
		if !slices.Contains(got, want) {
			t.Errorf("tools/list lacks %s: %v", want, got)
		}
	}

	_, body := a.call("list_targets", map[string]any{})
	var names []string
	for _, tg := range body["targets"].([]any) {
		names = append(names, tg.(map[string]any)["name"].(string))
	}
	if !slices.Equal(names, []string{"web-1", "web-1-pw", "web-2", "web-2-bare", "web-2-ca"}) {
		t.Errorf("targets %v", names)
	}

	// A script on each runner mode and on the password login.
	for _, target := range []string{"web-1", "web-2", "web-1-pw", "web-2-bare"} {
		res, body := a.call("uptime", map[string]any{"target": target})
		if res.IsError || !strings.Contains(body["stdout"].(string), "load average") {
			t.Errorf("uptime on %s: %v", target, body)
		}
	}

	// Fan-out across both targets.
	res, body := a.call("tail_log", map[string]any{"targets": []string{"web-1", "web-2"}, "log": "errors", "lines": 3})
	if res.IsError {
		t.Fatalf("fan-out: %v", body)
	}
	results := body["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("fan-out results %v", results)
	}
	for _, r := range results {
		m := r.(map[string]any)
		out, _ := m["stdout"].(string)
		if m["ok"] != true || strings.Count(out, "\n") != 3 || !strings.Contains(out, "ERROR "+m["target"].(string)) {
			t.Errorf("fan-out result %v", m)
		}
	}

	// Structured output.
	res, _ = a.call("disk_report", map[string]any{"target": "web-1"})
	sc, ok := res.StructuredContent.(map[string]any)
	if res.IsError || !ok || sc["filesystems"] == nil {
		t.Errorf("disk_report structured content %v", res.StructuredContent)
	}

	// Built-ins, confined to the root.
	res, body = a.call("tail_file", map[string]any{"target": "web-2", "root": "logs", "path": "app.log", "lines": 2})
	if res.IsError || !strings.Contains(body["stdout"].(string), "request 300 ok") {
		t.Errorf("tail_file %v", body)
	}
	onTarget(t, "web-1", "ln -sfn /etc/passwd /var/log/app/passwd-link")
	defer onTarget(t, "web-1", "rm -f /var/log/app/passwd-link")
	for _, p := range []string{"../../../etc/passwd", "passwd-link"} {
		res, body = a.call("read_file", map[string]any{"target": "web-1", "root": "logs", "path": p})
		if out, _ := body["stdout"].(string); !res.IsError || strings.Contains(out, "root:") {
			t.Errorf("read_file %s escaped its root: %v", p, body)
		}
	}
}

// testNoRunner covers runner mode none on web-2-bare: scripts run with
// parameters intact, built-ins are not offered, a timeout stops the whole
// script, and nothing is placed (the footprint test checks web-2's home).
func testNoRunner(t *testing.T) {
	a := connectAgent(t)
	_, body := a.call("list_targets", map[string]any{})
	for _, tg := range body["targets"].([]any) {
		m := tg.(map[string]any)
		var tools []string
		for _, x := range m["tools"].([]any) {
			tools = append(tools, x.(string))
		}
		hasBuiltin := slices.Contains(tools, "read_file")
		if bare := m["name"] == "web-2-bare"; bare == hasBuiltin || !slices.Contains(tools, "uptime") {
			t.Errorf("tools of %s: %v", m["name"], tools)
		}
	}
	if res, body := a.call("read_file", map[string]any{"target": "web-2-bare", "root": "logs", "path": "app.log"}); !res.IsError {
		t.Errorf("a built-in ran without the runner: %v", body)
	}

	// Parameters reach the script as single arguments, unparsed.
	res, body := a.call("tail_log", map[string]any{"target": "web-2-bare", "log": "errors", "lines": 2})
	if out, _ := body["stdout"].(string); res.IsError || strings.Count(out, "\n") != 2 {
		t.Errorf("tail_log on web-2-bare: %v", body)
	}

	dir := t.TempDir()
	def := `{"name": "itest_sleep", "type": "shell", "description": "Sleeps past its timeout.", "timeout": "2s",
	  "params": {"type": "object", "additionalProperties": false, "properties": {}}}`
	if err := os.WriteFile(filepath.Join(dir, "tool.json"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte("echo started\nsleep 300 &\nsleep 300\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli(t, "script", "create", "itest_sleep", "--type", "shell",
		"--def", filepath.Join(dir, "tool.json"), "--body", filepath.Join(dir, "script"))
	defer cli(t, "script", "delete", "itest_sleep")
	eventually(t, 10*time.Second, "itest_sleep to be listed", func() bool { return slices.Contains(a.tools(), "itest_sleep") })
	start := time.Now()
	_, body = a.call("itest_sleep", map[string]any{"target": "web-2-bare"})
	if body["timed_out"] != true || body["stdout"] != "started\n" || time.Since(start) > 20*time.Second {
		t.Errorf("itest_sleep after %s: %v", time.Since(start), body)
	}
	eventually(t, 10*time.Second, "the script's processes to end", func() bool {
		return strings.TrimSpace(onTarget(t, "web-2", "pgrep -u deploy -x sleep || true")) == ""
	})

	if out := cli(t, "connection", "test", "web-2-bare"); !strings.Contains(out, "runner:     none") || !strings.Contains(out, "/bin/sh") {
		t.Errorf("connection test web-2-bare:\n%s", out)
	}
}

// testLiveCatalog: every script is a tool on every connection, and a token
// made with --tool-tag sees a script the moment it is tagged, without
// reconnecting; the GUI shows the same set.
func testLiveCatalog(t *testing.T) {
	a := connectAgent(t) // dev-agent: all tools
	secret := secretIn(t, cli(t, "token", "create", "itest-tag", "--connection", "web-2", "--tool-tag", "itest"))
	defer cli(t, "token", "revoke", "itest-tag")
	l := connectAs(t, secret)
	if got := l.tools(); !slices.Equal(got, []string{"list_targets"}) {
		t.Fatalf("tag token before any script has the tag: %v", got)
	}

	dir := t.TempDir()
	def := `{"name": "itest_echo", "type": "shell", "description": "Echo for the integration test.",
	  "params": {"type": "object", "additionalProperties": false, "properties": {}}}`
	if err := os.WriteFile(filepath.Join(dir, "tool.json"), []byte(def), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "script"), []byte("echo itest-ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cli(t, "script", "create", "itest_echo", "--type", "shell",
		"--def", filepath.Join(dir, "tool.json"), "--body", filepath.Join(dir, "script"))
	defer cli(t, "script", "delete", "itest_echo")
	select {
	case <-a.changed:
	case <-time.After(10 * time.Second):
		t.Error("no tools/list_changed for an all-tools token after a new script")
	}
	if !slices.Contains(a.tools(), "itest_echo") {
		t.Fatal("a new script is not offered to an all-tools token")
	}
	if slices.Contains(l.tools(), "itest_echo") {
		t.Fatal("an untagged script is offered to a tag token")
	}

	cli(t, "script", "update", "itest_echo", "--add-tag", "itest")
	eventually(t, 10*time.Second, "the tagged script to be listed", func() bool {
		return slices.Equal(l.tools(), []string{"itest_echo", "list_targets", "read_output"})
	})
	res, body := l.call("itest_echo", map[string]any{"target": "web-2"})
	if res.IsError || body["stdout"] != "itest-ok\n" {
		t.Fatalf("itest_echo %v", body)
	}
	if _, err := l.cs.CallTool(ctx(t), &mcp.CallToolParams{Name: "uptime", Arguments: map[string]any{"target": "web-2"}}); err == nil {
		t.Error("the tag token ran uptime")
	}
	if res, err := l.cs.CallTool(ctx(t), &mcp.CallToolParams{Name: "itest_echo", Arguments: map[string]any{"target": "web-1"}}); err == nil && !res.IsError {
		t.Error("the tag token ran on web-1, outside its connections")
	}

	// The CLI and the GUI show the same set.
	if out := cli(t, "token", "show", "itest-tag"); !strings.Contains(out, "itest_echo") || strings.Contains(out, "uptime") {
		t.Errorf("token show:\n%s", out)
	}
	if out := cli(t, "tool", "list", "--tag", "itest"); !strings.Contains(out, "itest_echo") || strings.Contains(out, "uptime") {
		t.Errorf("tool list --tag:\n%s", out)
	}
	web := signInWeb(t)
	for _, p := range []string{"/scripts?tag=itest", "/tokens/itest-tag/tools"} {
		status, page := web.send("GET", p, nil)
		if status != 200 || !strings.Contains(page, `href="/scripts/itest_echo"`) || strings.Contains(page, `href="/scripts/uptime"`) {
			t.Errorf("GET %s: %d\n%.3000s", p, status, page)
		}
	}

	cli(t, "script", "update", "itest_echo", "--remove-tag", "itest")
	eventually(t, 10*time.Second, "the script to disappear", func() bool { return !slices.Contains(l.tools(), "itest_echo") })
}

// testAllowDeny: deny always wins. A token that reaches every connection
// except those tagged password reaches web-1 but not web-1-pw, and a tool
// allowed by name is refused when denied by tag.
func testAllowDeny(t *testing.T) {
	secret := secretIn(t, cli(t, "token", "create", "itest-deny", "--all-connections", "--deny-tag", "password",
		"--tool", "uptime", "--tool", "tail_log", "--deny-tool-tag", "logs"))
	defer cli(t, "token", "revoke", "itest-deny")
	d := connectAs(t, secret)
	if got := d.tools(); !slices.Equal(got, []string{"list_targets", "read_output", "uptime"}) {
		t.Fatalf("tools of a token that denies the tag logs: %v", got)
	}
	_, targets := d.call("list_targets", map[string]any{})
	listed, _ := json.Marshal(targets)
	if !strings.Contains(string(listed), `"web-1"`) || strings.Contains(string(listed), "web-1-pw") {
		t.Errorf("list_targets of a token that denies the tag password:\n%s", listed)
	}
	if res, body := d.call("uptime", map[string]any{"target": "web-1"}); res.IsError || body["ok"] != true {
		t.Fatalf("uptime on web-1: %v", body)
	}
	if res, err := d.cs.CallTool(ctx(t), &mcp.CallToolParams{Name: "uptime", Arguments: map[string]any{"target": "web-1-pw"}}); err == nil && !res.IsError {
		t.Error("the token ran on web-1-pw, which is denied by its tag")
	}
	if res, err := d.cs.CallTool(ctx(t), &mcp.CallToolParams{Name: "tail_log", Arguments: map[string]any{"target": "web-1", "log": "errors"}}); err == nil && !res.IsError {
		t.Error("the token ran tail_log, allowed by name but denied by its tag")
	}
	if out := cli(t, "token", "show", "itest-deny"); !strings.Contains(out, "except tag:password") || !strings.Contains(out, "except tag:logs") {
		t.Errorf("token show:\n%s", out)
	}
}

const keptRunner = "/home/deploy/.airlock/airlock-runner"

func testTamperedRunner(t *testing.T) {
	a := connectAgent(t)
	sum := func() string { return strings.Fields(onTarget(t, "web-1", "sha256sum "+keptRunner))[0] }
	good := sum()
	onTarget(t, "web-1", "printf x >> "+keptRunner)
	if sum() == good {
		t.Fatal("tampering did not change the file")
	}
	res, body := a.call("uptime", map[string]any{"target": "web-1"})
	if res.IsError {
		t.Fatalf("call after tampering: %v", body)
	}
	if got := sum(); got != good {
		t.Fatalf("runner not replaced: sha256 %s, want %s", got, good)
	}
}

func testStaleSweep(t *testing.T) {
	stale := "/home/deploy/.airlock-run-0123456789abcdef0123456789abcdef"
	onTarget(t, "web-2", "mkdir "+stale+" && touch "+stale+"/r && chown -R deploy:deploy "+stale+
		" && touch -d '15 minutes ago' "+stale)
	fresh := "/home/deploy/.airlock-run-fedcba9876543210fedcba9876543210"
	onTarget(t, "web-2", "mkdir "+fresh+" && chown deploy:deploy "+fresh)

	// Sweeps run when a connection is opened; restarting the gateway
	// drops its pooled connections.
	compose(t, "restart", "gateway")
	waitHealthy(t)
	a := connectAgent(t)
	if res, body := a.call("uptime", map[string]any{"target": "web-2"}); res.IsError {
		t.Fatalf("uptime on web-2: %v", body)
	}
	if out := onTarget(t, "web-2", "ls -d /home/deploy/.airlock-run-* 2>/dev/null || true"); strings.TrimSpace(out) != fresh {
		t.Fatalf("after sweep: %q, want only the fresh folder", out)
	}
	onTarget(t, "web-2", "rm -rf "+fresh)
}

func testBlockedOnce(t *testing.T) {
	pub, err := os.ReadFile(filepath.Join(stateDir, "hostkeys", "web-1", "ssh_host_ed25519_key.pub"))
	if err != nil {
		t.Fatal(err)
	}
	hk, _, _, _, err := ssh.ParseAuthorizedKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	// A key web-1 has never seen, for a user it does not have.
	cli(t, "credential", "create", "itest-bad", "--type", "ssh_key")
	defer cli(t, "credential", "delete", "itest-bad")
	cli(t, "connection", "create", "itest-probe", "--host", "web-1", "--user", "itestprobe",
		"--credential", "itest-bad", "--tag", "dev",
		"--host-key-fingerprint", ssh.FingerprintSHA256(hk))
	defer cli(t, "connection", "delete", "itest-probe")

	attempts := func() int {
		return strings.Count(compose(t, "logs", "--no-color", "web-1"), "Invalid user itestprobe")
	}
	if n := attempts(); n != 0 {
		t.Fatalf("%d login attempts before the test", n)
	}
	a := connectAgent(t)
	for i := range 3 {
		res, body := a.call("uptime", map[string]any{"target": "itest-probe"})
		if !res.IsError || errCode(body) != "target_unavailable" {
			t.Fatalf("call %d: %v", i, body)
		}
	}
	if n := attempts(); n != 1 {
		t.Fatalf("%d login attempts, want exactly 1", n)
	}
	blocked := func() bool {
		return strings.Contains(cli(t, "connection", "show", "itest-probe", "--json"), `"blocked"`)
	}
	if !blocked() {
		t.Error("connection show does not report the block")
	}
	cli(t, "connection", "unblock", "itest-probe")
	if blocked() {
		t.Error("still blocked after unblock")
	}
}

// timestamp is an RFC 3339 time, whose seconds could read as a port.
var timestamp = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)

func testNoLeaks(t *testing.T) {
	// Fixture details an agent must never see in what airlock writes.
	for _, s := range seen {
		low := strings.ToLower(timestamp.ReplaceAllString(s, ""))
		for _, leak := range []string{"deploy", "pwuser", "itestprobe", "/var/log/app", ".airlock", "airlock-runner",
			"deploy-key", "itest-bad", "dev-agent", ":22"} {
			if strings.Contains(low, leak) {
				t.Errorf("agent saw %q in: %.300s", leak, s)
			}
		}
	}
	if len(seen) < 10 {
		t.Errorf("only %d agent responses recorded", len(seen))
	}
}

func testFootprint(t *testing.T, before map[string][]string) {
	for _, target := range []string{"web-1", "web-2"} {
		out := onTarget(t, target, "sha256sum -c /root/authorized_keys.sha256")
		if !strings.Contains(out, ": OK") {
			t.Errorf("%s authorized_keys changed: %s", target, out)
		}
	}
	diff := func(target string) []string {
		var added []string
		for _, p := range homeListing(t, target) {
			if !slices.Contains(before[target], p) {
				added = append(added, p)
			}
		}
		return added
	}
	// A tunnel relay, and the .airlock it is in, stay while its pooled SSH
	// connection does. The databases on both servers are reached through one.
	relay := func(p string) bool { return strings.HasPrefix(p, "./.airlock/relay-") }
	left := diff("web-2")
	if slices.ContainsFunc(left, relay) {
		left = slices.DeleteFunc(left, func(p string) bool { return p == "./.airlock" || relay(p) })
	}
	if len(left) != 0 {
		t.Errorf("ephemeral mode left %v in web-2's home", left)
	}
	if got := slices.DeleteFunc(diff("web-1"), relay); !slices.Equal(got, []string{"./.airlock", "./.airlock/airlock-runner"}) {
		t.Errorf("kept mode changed web-1's home by %v", got)
	}
	for _, target := range []string{"web-1", "web-2"} {
		cli(t, "connection", "uninstall", target)
		if got := diff(target); len(got) != 0 {
			t.Errorf("uninstall left %v in %s's home", got, target)
		}
	}
}

// testMCPHeaders saves the seeded agent token as a saved token in the client
// container, gets the header the way Claude Code's headersHelper would
// (from a nested project folder), and opens an MCP session with it.
func testMCPHeaders(t *testing.T) {
	script := `set -eu
if airlock token save owner --server http://gateway:8443 --token-stdin < /dev-state/owner.token 2>/dev/null; then
  echo "owner token accepted as a saved token"; exit 1
fi
airlock token save itest --server http://gateway:8443 --token-stdin < /dev-state/agent.token
mkdir -p /tmp/proj/src/pkg
# airlock use writes both project files; nothing is hand-written.
cd /tmp/proj
printf '{"mcpServers":{"other":{"command":"other"}}}' > .mcp.json
if airlock use nobody 2>/dev/null; then echo "use took an unknown token"; exit 1; fi
test ! -e .airlock.json
airlock use itest
jq -e '.url == "http://gateway:8443/mcp" and .token == "itest"' .airlock.json >/dev/null
jq -e '.mcpServers.other.command == "other" and .mcpServers.airlock.type == "http"
  and .mcpServers.airlock.url == "http://gateway:8443/mcp"
  and .mcpServers.airlock.headersHelper == "airlock mcp headers"' .mcp.json >/dev/null
cd /tmp/proj/src/pkg
airlock use --json | jq -e '.active.token == "itest" and .active.source == "/tmp/proj/.airlock.json"' >/dev/null
# The default token serves folders without a project file.
(cd /tmp && ! airlock mcp headers >/dev/null 2>&1)
airlock use itest --global
(cd /tmp && airlock mcp headers | jq -e 'keys == ["Authorization"]' >/dev/null)
airlock use --global --unset
if CLAUDE_CODE_MCP_SERVER_URL=http://elsewhere:8443/mcp airlock mcp headers >/dev/null 2>&1; then
  echo "token handed out for another server"; exit 1
fi
h=$(CLAUDE_CODE_MCP_SERVER_URL=http://gateway:8443/mcp airlock mcp headers)
airlock token forget itest
printf '%s' "$h" | jq -e 'keys == ["Authorization"]' >/dev/null
curl -sf http://gateway:8443/mcp -H "Authorization: $(printf '%s' "$h" | jq -r .Authorization)" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"itest","version":"1"}}}'
`
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", script)
	if !strings.Contains(out, `"serverInfo"`) {
		t.Fatalf("initialize with the helper's header:\n%s", out)
	}
}

// secretIn returns the agent token printed by airlock token create.
func secretIn(t *testing.T, out string) string {
	t.Helper()
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "alk_") {
			return strings.TrimSpace(l)
		}
	}
	t.Fatalf("no secret in:\n%s", out)
	return ""
}
