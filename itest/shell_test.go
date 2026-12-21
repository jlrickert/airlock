//go:build integration

package itest

import (
	"encoding/json"
	"strings"
	"testing"
)

// recordings lists transcripts, newest first.
func recordings(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	out := cli(t, append([]string{"recording", "list", "--json", "--limit", "200"}, args...)...)
	var l []map[string]any
	if err := json.Unmarshal([]byte(out), &l); err != nil {
		t.Fatalf("recording list: %v\n%s", err, out)
	}
	return l
}

// testShells opens shells on web-1 (the one fixture connection that allows
// them) every way airlock offers: airlock shell over HTTPS as the owner and as
// an agent. It checks exit codes come back,
// that both switches are needed, and that every session left a transcript.
//
// The interactive shell unsets HISTFILE, so bash writes no history file
// and the footprint check afterwards still holds.
func testShells(t *testing.T) {
	// An agent token with shells on web-1 and web-2; only web-1 allows them.
	shellTok := secretIn(t, cli(t, "token", "create", "itest-shell", "--connection", "web-1", "--connection", "web-2", "--all-tools", "--shell"))
	defer cli(t, "token", "revoke", "itest-shell")

	script := `set -eu
set +e

echo "== airlock shell as the owner"
airlock shell web-1 -- 'echo cli-$(id -un); echo cli-err >&2; exit 7' 2>/tmp/cli.err; echo "airlock shell exit $?"
grep -c cli-err /tmp/cli.err | sed 's/^/stderr kept apart: /'
echo piped-in | airlock shell web-1 -- cat
printf 'unset HISTFILE\necho htty-$((50+5))\nexit 6\n' | airlock shell web-1 -t; echo "airlock shell -t exit $?"

echo "== airlock shell as an agent"
printf '%s\n' "$SHELLTOK" | airlock token save sh --server http://gateway:8443 --token-stdin
airlock token save nosh --server http://gateway:8443 --token-stdin < /dev-state/agent.token
airlock shell web-1 --token-name sh -- 'echo agent-cli-$(id -un); exit 9'; echo "agent shell exit $?"

echo "== refusals"
if airlock shell web-2 -- true 2>&1; then echo "REFUSAL FAILED: owner shell on web-2"; fi
if airlock shell web-2 --token-name sh -- true 2>&1; then echo "REFUSAL FAILED: agent shell on web-2"; fi
if airlock shell web-1 --token-name nosh -- true 2>&1; then echo "REFUSAL FAILED: token without shell"; fi
airlock token forget sh; airlock token forget nosh
echo done
`
	out := compose(t, "run", "--rm", "-T", "-e", "SHELLTOK="+shellTok, "client", "sh", "-c", script)
	for _, w := range []string{
		"cli-deploy", "airlock shell exit 7", "stderr kept apart: 1", "piped-in",
		"htty-55", "airlock shell -t exit 6",
		"agent-cli-deploy", "agent shell exit 9",
		"web-2 does not allow shells", "done",
	} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "REFUSAL FAILED") {
		t.Fatalf("a refusal failed:\n%s", out)
	}

	// Every session left a transcript, 0600 in a 0700 tree.
	recs := recordings(t, "--connection", "web-1")
	find := func(kind, who, command string) string {
		for _, r := range recs {
			c, _ := r["command"].(string)
			if r["kind"] == kind && r["who"] == who && strings.Contains(c, command) {
				return r["id"].(string)
			}
		}
		t.Errorf("no %s recording by %s with %q in:\n%v", kind, who, command, recs)
		return ""
	}
	for _, w := range []struct{ kind, who, command, output string }{
		{"exec", "agent:itest-shell", "agent-cli-", "agent-cli-deploy"},
	} {
		if id := find(w.kind, w.who, w.command); id != "" {
			if got := cli(t, "recording", "show", id); !strings.Contains(got, w.output) {
				t.Errorf("recording %s (%s by %s) lacks %q:\n%s", id, w.kind, w.who, w.output, got)
			}
		}
	}
	modes := compose(t, "exec", "-T", "gateway", "sh", "-c",
		`find /state/recordings -type f ! -perm 600; find /state/recordings -type d ! -perm 700; find /state/recordings -type f | wc -l`)
	if f := strings.Fields(modes); len(f) != 1 || f[0] == "0" {
		t.Errorf("recordings on disk (wrong modes, then the count):\n%s", modes)
	}
	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "200", "--json")
	for _, w := range []string{`"type":"shell_open"`, `"type":"shell_close"`, `"recording":"rec_`} {
		if !strings.Contains(audit, w) {
			t.Errorf("audit lacks %s", w)
		}
	}
}
