//go:build integration

package itest

import (
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// testOperations scrapes the metrics after the tool and tunnel tests,
// and runs airlockd status and a backup inside the gateway container.
func testOperations(t *testing.T) {
	resp, err := http.Get(metricsURL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := string(body)
	if resp.StatusCode != 200 {
		t.Fatalf("metrics: %d\n%s", resp.StatusCode, m)
	}
	for _, want := range []string{
		`airlock_tool_calls_total{connection="web-1",result="ok",tool="uptime"} `,
		`airlock_tool_call_duration_seconds_count{tool="uptime"} `,
		`airlock_tunnels_opened_total{connection="web-1",kind="agent",result="ok"} `,
		`airlock_tunnels_opened_total{connection="web-1",kind="sshkey",result="ok"} `,
		`airlock_ssh_logins_total{result="ok"} `,
		"# TYPE airlock_connection_blocked gauge",
		"airlock_vault_sealed 0",
		`airlock_build_info{version="`,
	} {
		if !strings.Contains(m, want) {
			t.Errorf("metrics lack %q", want)
		}
	}
	// The 64 MiB transfers through tunnels are counted.
	down := regexp.MustCompile(`airlock_tunnel_bytes_total\{connection="web-1",direction="down"\} (\d+)`).FindStringSubmatch(m)
	if n, _ := strconv.ParseInt(safeIndex(down, 1), 10, 64); n < 64<<20 {
		t.Errorf("tunnel bytes down = %q, want at least 64 MiB", safeIndex(down, 1))
	}
	if strings.Contains(m, "token=") || strings.Contains(m, "alk_") {
		t.Error("metrics name a token")
	}

	status := compose(t, "exec", "-T", "gateway", "airlockd", "status")
	for _, want := range []string{"vault: unlocked", "api: ", "web: ", "ssh endpoint: ", "metrics: ", "tunnels: "} {
		if !strings.Contains(status, want) {
			t.Errorf("airlockd status lacks %q:\n%s", want, status)
		}
	}

	out := compose(t, "exec", "-T", "gateway", "sh", "-c",
		"airlockd backup create --out /state/itest-backup.db && airlockd backup check --in /state/itest-backup.db; rc=$?; rm -f /state/itest-backup.db; exit $rc")
	if !regexp.MustCompile(`(?m)^[0-9a-f]{64}  /state/itest-backup\.db$`).MatchString(out) || !strings.Contains(out, "backup ok: ") {
		t.Errorf("backup:\n%s", out)
	}
}

func safeIndex(s []string, i int) string {
	if i < len(s) {
		return s[i]
	}
	return ""
}
