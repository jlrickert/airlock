package cli

import (
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

func TestSettingsCommands(t *testing.T) {
	h := newHarness(t)
	if out := h.ok("settings show", ""); !strings.Contains(out, "airlock") || !strings.Contains(out, "system") || !strings.Contains(out, "new connections: runner") {
		t.Fatalf("show: %s", out)
	}
	h.fails("settings set", "", ExitUsage, "nothing to change")
	h.ok("credential create web-key --type ssh_key", "")
	h.ok("settings set --theme kanagawa --scheme dark --runner-mode ephemeral --user deploy --credential web-key --add-tag web --set-root logs=/var/log", "")
	st := h.st.Settings()
	d := st.NewConnection
	if st.Theme != store.ThemeKanagawa || st.Scheme != store.SchemeDark || d.RunnerMode != store.RunnerEphemeral ||
		d.User != "deploy" || d.Credential != "web-key" || d.Tags[0] != "web" || d.Roots["logs"] != "/var/log" {
		t.Fatalf("saved %+v", st)
	}
	// A connection created without them takes the defaults.
	h.ok("connection create web-1 --host w.example.com --host-key-fingerprint "+h.fp, "")
	if c, err := h.st.GetConnection("web-1"); err != nil || c.RunnerMode != store.RunnerEphemeral || c.User != "deploy" || c.Credential != "web-key" {
		t.Fatalf("created %+v %v", c, err)
	}
	// Flags not given keep their value; an empty one clears.
	h.ok("settings set --user= --remove-tag web", "")
	if st = h.st.Settings(); st.Theme != store.ThemeKanagawa || st.NewConnection.User != "" || len(st.NewConnection.Tags) != 0 {
		t.Fatalf("after partial set %+v", st)
	}
	h.fails("settings set --theme neon", "", ExitError, "theme must be")
	if out := h.ok("settings show --json", ""); !strings.Contains(out, `"theme": "kanagawa"`) || !strings.Contains(out, `"runner_mode": "ephemeral"`) {
		t.Fatalf("json: %s", out)
	}
}
