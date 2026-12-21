package cli

import (
	"strings"
	"testing"
)

func TestToolListByTag(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	// As the owner: every script and built-in, filtered by any tag.
	out := h.ok("tool list --tag logs --tag writes", "")
	if !strings.Contains(out, "tail_log") || !strings.Contains(out, "restart_app") || strings.Contains(out, "read_file") || !strings.Contains(out, "TAGS") {
		t.Fatalf("owner tool list --tag:\n%s", out)
	}
	if out := h.ok("tool list --tag builtin", ""); !strings.Contains(out, "read_file") || strings.Contains(out, "tail_log") {
		t.Fatalf("owner tool list --tag builtin:\n%s", out)
	}
	// With the agent token: only what it may call.
	if out := h.ok("tool list --token-name ops --tag logs", ""); !strings.Contains(out, "tail_log") || !strings.Contains(out, "logs") {
		t.Fatalf("agent tool list --tag logs:\n%s", out)
	}
	if out := h.ok("tool list --token-name ops --tag writes", ""); strings.Contains(out, "tail_log") {
		t.Fatalf("agent tool list --tag writes:\n%s", out)
	}
	if out := h.ok("builtin list", ""); !strings.Contains(out, "TAGS") || !strings.Contains(out, "builtin files") {
		t.Fatalf("builtin list:\n%s", out)
	}
}

func TestTagCompletion(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	_, out, _ := h.runArgs([]string{"__complete", "connection", "create", "x", "--tag", ""}, "")
	for _, want := range []string{"prod\n", "staging\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("--tag completion lacks %q:\n%s", want, out)
		}
	}
	_, out, _ = h.runArgs([]string{"__complete", "token", "create", "x", "--deny-tool-tag", ""}, "")
	for _, want := range []string{"logs\n", "writes\n", "builtin\n", "shell\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("--deny-tool-tag completion lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "prod\n") {
		t.Errorf("--deny-tool-tag offers a connection-only tag:\n%s", out)
	}
	_, out, _ = h.runArgs([]string{"__complete", "token", "update", "x", "--add-deny-connection", ""}, "")
	if !strings.Contains(out, "web-1\n") {
		t.Errorf("--add-deny-connection completion:\n%s", out)
	}
}
