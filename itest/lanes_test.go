//go:build integration

package itest

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testTunnelLanes checks what the earlier tunnel steps left in the audit
// log: web-1 (a kept runner) striped its tunnels over several lanes. It
// then opens a tunnel on web-2-bare (no runner), which must use one
// channel, and a service with a 2s idle_timeout, which must close as
// idle long before airlockd's own 30m.
func testTunnelLanes(t *testing.T) {
	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "500", "--json")
	if !regexp.MustCompile(`"type":"tunnel_open".*"lanes":([2-9]|[12][0-9]|3[0-2])[,}]`).MatchString(audit) {
		t.Errorf("no striped tunnel on web-1:\n%.3000s", audit)
	}

	cli(t, "connection", "update", "web-2-bare", "--add-tunnel-port", "22")
	defer cli(t, "connection", "update", "web-2-bare", "--remove-tunnel-port", "22")
	cli(t, "connection", "update", "web-1", "--set-service", "itest_idle=port:8080", "--service-idle-timeout", "itest_idle=2s")
	defer cli(t, "connection", "update", "web-1", "--unset-service", "itest_idle")
	if out := cli(t, "connection", "show", "web-1"); !strings.Contains(out, "idle_timeout=2s") {
		t.Errorf("connection show lacks the limit:\n%s", out)
	}

	// --stdio reads its stdin to the end, as nc does, so the client runs
	// for the whole sleep; the audit record says when airlockd ended it.
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `set -eu
echo "banner $(printf '' | airlock tunnel open web-2-bare --port 22 --stdio | head -c 7)"
sleep 8 | airlock tunnel open web-1 --service itest_idle --stdio >/dev/null 2>&1 || true`)
	if !strings.Contains(out, "banner SSH-2.0") {
		t.Errorf("web-2-bare tunnel:\n%s", out)
	}

	bare := cli(t, "audit", "tail", "--connection", "web-2-bare", "--limit", "50", "--json")
	if !regexp.MustCompile(`"type":"tunnel_open".*"lanes":1[,}]`).MatchString(bare) {
		t.Errorf("web-2-bare tunnel not on one lane:\n%.2000s", bare)
	}
	idle := regexp.MustCompile(`"duration_ms":(\d+).*"reason":"idle".*"service":"itest_idle"`)
	var m []string
	eventually(t, 10*time.Second, "the idle close in the audit log", func() bool {
		m = idle.FindStringSubmatch(cli(t, "audit", "tail", "--connection", "web-1", "--limit", "20", "--json"))
		return m != nil
	})
	if ms, _ := strconv.Atoi(m[1]); ms < 2000 || ms > 6000 {
		t.Errorf("the 2s idle service closed after %dms", ms)
	}
}
