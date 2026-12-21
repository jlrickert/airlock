package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// helpCommands returns the command names listed under "Available Commands".
func helpCommands(help string) []string {
	var names []string
	in := false
	for _, line := range strings.Split(help, "\n") {
		switch {
		case strings.HasPrefix(line, "Available Commands:"):
			in = true
		case in && strings.TrimSpace(line) == "":
			in = false
		case in:
			names = append(names, strings.Fields(line)[0])
		}
	}
	return names
}

// toAgentMachine drops the owner session and chooses the saved token ops
// for a project folder, as on a machine where only an agent runs.
func toAgentMachine(t *testing.T, h *harness) {
	t.Helper()
	h.wd = h.dir
	h.ok("use ops --no-mcp", "")
	if err := os.Remove(filepath.Join(h.config, "airlock", "session.json")); err != nil {
		t.Fatal(err)
	}
}

func TestAgentMachineHidesOwnerCommands(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	ownerHelp := h.ok("--help", "")
	for _, want := range []string{"connection", "script", "credential", "tool", "target"} {
		if !strings.Contains(strings.Join(helpCommands(ownerHelp), " "), want) {
			t.Fatalf("owner help lacks %s:\n%s", want, ownerHelp)
		}
	}

	toAgentMachine(t, h)
	help := h.ok("--help", "")
	t.Logf("root help: owner %d bytes, agent %d bytes", len(ownerHelp), len(help))
	if !strings.Contains(help, "saved token ops (from "+filepath.Join(h.dir, ".airlock.json")+")") ||
		!strings.Contains(help, "airlock tool run NAME --target T") {
		t.Fatalf("agent help has no workflow:\n%s", help)
	}
	got := " " + strings.Join(helpCommands(help), " ") + " "
	for _, hidden := range ownerOnly {
		if !strings.Contains(hidden, " ") && strings.Contains(got, " "+hidden+" ") {
			t.Errorf("agent help lists %s:\n%s", hidden, help)
		}
	}
	for _, want := range []string{"target", "tool", "tunnel", "shell", "mcp", "use", "whoami", "token"} {
		if !strings.Contains(got, " "+want+" ") {
			t.Errorf("agent help lacks %s:\n%s", want, help)
		}
	}
	if verbs := helpCommands(h.ok("token --help", "")); strings.Join(verbs, " ") != "forget save saved" {
		t.Errorf("token verbs on an agent machine: %v", verbs)
	}
	if verbs := helpCommands(h.ok("tunnel --help", "")); strings.Join(verbs, " ") != "open" {
		t.Errorf("tunnel verbs on an agent machine: %v", verbs)
	}

	_, out, _ := h.runArgs([]string{"__complete", ""}, "")
	for _, hidden := range []string{"connection", "script", "credential", "vault", "login"} {
		if strings.Contains(out, "\n"+hidden+"\t") || strings.HasPrefix(out, hidden+"\t") {
			t.Errorf("completion offers %s:\n%s", hidden, out)
		}
	}
	if !strings.Contains(out, "tool\t") {
		t.Errorf("completion lacks tool:\n%s", out)
	}
}

func TestAgentMachineRefusesOwnerCommands(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	toAgentMachine(t, h)
	for _, args := range []string{"connection list", "script show tail_log", "token list", "token create x --all-tools",
		"tunnel list", "status", "login --server http://example.com", "vault status"} {
		code, out, errs := h.run(args, "")
		if code != ExitDenied || !strings.Contains(errs, "no permission: this needs the owner") ||
			strings.Contains(errs, "login") || out != "" {
			t.Errorf("airlock %s: exit %d\nstdout: %s\nstderr: %s", args, code, out, errs)
		}
	}
	// The agent's own commands still work.
	if out := h.ok("tool list", ""); !strings.Contains(out, "tail_log") {
		t.Fatalf("tool list: %s", out)
	}
	if out := h.ok("token saved", ""); !strings.Contains(out, "ops") {
		t.Fatalf("token saved: %s", out)
	}
	if out := h.ok("whoami", ""); !strings.Contains(out, "saved agent token ops at http://") {
		t.Fatalf("whoami: %s", out)
	}
}

func TestNoRoleShowsEverything(t *testing.T) {
	h := newHarness(t)
	if err := os.Remove(filepath.Join(h.config, "airlock", "session.json")); err != nil {
		t.Fatal(err)
	}
	got := " " + strings.Join(helpCommands(h.ok("--help", "")), " ") + " "
	for _, want := range []string{"login", "connection", "script", "token", "tool"} {
		if !strings.Contains(got, " "+want+" ") {
			t.Errorf("help without a role lacks %s: %s", want, got)
		}
	}
	h.fails("connection list", "", ExitError, "not logged in; run airlock login")
}
