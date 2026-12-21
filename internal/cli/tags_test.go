package cli

import (
	"strings"
	"testing"
)

func TestToolListByTag(t *testing.T) {
	h, _, _, _ := agentHarness(t)
	// As the owner: every script, filtered by any tag.
	out := h.ok("tool list --tag logs --tag writes", "")
	if !strings.Contains(out, "tail_log") || !strings.Contains(out, "restart_app") || !strings.Contains(out, "TAGS") {
		t.Fatalf("owner tool list --tag:\n%s", out)
	}
}
