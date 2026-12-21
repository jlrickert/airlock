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
