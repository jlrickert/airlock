//go:build integration

package itest

import (
	"regexp"
	"strings"
	"testing"
)

// testTunnelLanes checks what the earlier tunnel steps left in the audit
// log: web-1 (a kept runner) striped its tunnels over several lanes. It
// then opens a tunnel on web-2-bare (no runner), which must use one
// channel.
func testTunnelLanes(t *testing.T) {
	audit := cli(t, "audit", "tail", "--connection", "web-1", "--limit", "500", "--json")
	if !regexp.MustCompile(`"type":"tunnel_open".*"lanes":([2-9]|[12][0-9]|3[0-2])[,}]`).MatchString(audit) {
		t.Errorf("no striped tunnel on web-1:\n%.3000s", audit)
	}

	cli(t, "connection", "update", "web-2-bare", "--add-tunnel-port", "22")
	defer cli(t, "connection", "update", "web-2-bare", "--remove-tunnel-port", "22")

	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `set -eu
echo "banner $(printf '' | airlock tunnel open web-2-bare --port 22 --stdio | head -c 7)"`)
	if !strings.Contains(out, "banner SSH-2.0") {
		t.Errorf("web-2-bare tunnel:\n%s", out)
	}

	bare := cli(t, "audit", "tail", "--connection", "web-2-bare", "--limit", "50", "--json")
	if !regexp.MustCompile(`"type":"tunnel_open".*"lanes":1[,}]`).MatchString(bare) {
		t.Errorf("web-2-bare tunnel not on one lane:\n%.2000s", bare)
	}
}
