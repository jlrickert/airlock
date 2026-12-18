//go:build integration

package itest

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// TestIntegration runs in order: each step leaves the stack as the next
// expects, and the footprint checks at the end cover everything before.
func TestIntegration(t *testing.T) {
	// Homes as the images and the seed left them, before any tool ran.
	before := map[string][]string{"web-1": homeListing(t, "web-1"), "web-2": homeListing(t, "web-2")}

	t.Run("tools end to end", testEndToEnd)
	t.Run("live catalog", testLiveCatalog)
	t.Run("tampered runner is replaced", testTamperedRunner)
	t.Run("stale ephemeral folder is swept", testStaleSweep)
	t.Run("rejected login blocks once", testBlockedOnce)
	t.Run("agent sees no connection details", testNoLeaks)
	t.Run("web GUI sign-in", testWebSignIn)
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
	if !slices.Equal(names, []string{"web-1", "web-1-pw", "web-2"}) {
		t.Errorf("targets %v", names)
	}

	// A script on each runner mode and on the password login.
	for _, target := range []string{"web-1", "web-2", "web-1-pw"} {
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

func testLiveCatalog(t *testing.T) {
	a := connectAgent(t)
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
	if slices.Contains(a.tools(), "itest_echo") {
		t.Fatal("script visible before it was added to a group")
	}

	cli(t, "group", "update", "base", "--add-script", "itest_echo")
	select {
	case <-a.changed:
	case <-time.After(10 * time.Second):
		t.Error("no tools/list_changed after adding the script")
	}
	if !slices.Contains(a.tools(), "itest_echo") {
		t.Fatal("saved script not listed")
	}
	res, body := a.call("itest_echo", map[string]any{"target": "web-2"})
	if res.IsError || body["stdout"] != "itest-ok\n" {
		t.Fatalf("itest_echo %v", body)
	}

	cli(t, "group", "update", "base", "--remove-script", "itest_echo")
	eventually(t, 10*time.Second, "the script to disappear", func() bool { return !slices.Contains(a.tools(), "itest_echo") })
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
	cli(t, "credential", "generate", "itest-bad")
	defer cli(t, "credential", "delete", "itest-bad")
	cli(t, "connection", "create", "itest-probe", "--host", "web-1", "--user", "itestprobe",
		"--credential", "itest-bad", "--group", "base", "--label", "env=dev",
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

func testNoLeaks(t *testing.T) {
	// Fixture details an agent must never see in what airlock writes.
	for _, s := range seen {
		low := strings.ToLower(s)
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
	if got := diff("web-2"); len(got) != 0 {
		t.Errorf("ephemeral mode left %v in web-2's home", got)
	}
	if got := diff("web-1"); !slices.Equal(got, []string{"./.airlock", "./.airlock/airlock-runner"}) {
		t.Errorf("kept mode changed web-1's home by %v", got)
	}
	cli(t, "connection", "uninstall", "web-1")
	if got := diff("web-1"); len(got) != 0 {
		t.Errorf("uninstall left %v in web-1's home", got)
	}
}
