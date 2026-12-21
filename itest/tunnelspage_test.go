//go:build integration

package itest

import (
	"bytes"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testTunnelsPage watches the GUI's Tunnels tabs while clients work: an
// ssh login is listed while idle, its -L connection is Forwarded and an
// ssh -W one Direct, airlock tunnel open lands by where it takes the bytes
// in (a local port, or stdio), and ending the SSH session from the GUI
// stops the ssh client.
func testTunnelsPage(t *testing.T) {
	web := signInWeb(t)
	status, page := web.send("GET", "/tunnels/ssh", nil)
	if status != 200 || !strings.Contains(page, "<code>2222</code>") {
		t.Fatalf("tunnels SSH tab: %d\n%.3000s", status, page)
	}
	if status, about := web.send("GET", "/tunnels/about", nil); status != 200 || !strings.Contains(about, "What the words mean") {
		t.Fatalf("tunnels About tab: %d\n%.3000s", status, about)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		// No form on an empty page: any page with a form has the token.
		_, sec := web.send("GET", "/security/ssh", nil)
		if m = regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(sec); m == nil {
			t.Fatal("no CSRF token")
		}
	}
	csrf := m[1]

	script := `set -eu
ssh-keygen -q -t ed25519 -N '' -C itest-page -f /tmp/k
airlock sshkey create itest-page --file /tmp/k.pub >/dev/null
trap 'airlock sshkey delete itest-page >/dev/null 2>&1 || true' EXIT
airlock token save tun --server http://gateway:8443 --token-stdin < /dev-state/agent.token
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh
ssh -p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes \
  -o ExitOnForwardFailure=yes -i /tmp/k -N -L 15460:localhost:8080 web-1@gateway &
ssh=$!
airlock tunnel open web-1 --port 8080 --listen 127.0.0.1:15461 >/tmp/addr 2>/dev/null &
own=$!
( sleep 45; echo TIMEOUT; kill $ssh 2>/dev/null ) &
guard=$!
sleep 5   # logged in and listening, nothing connected
curl -s --limit-rate 2M http://127.0.0.1:15460/big.bin -o /dev/null &
( sleep 12 ) | airlock tunnel open web-1 --port 8080 --stdio --token-name tun >/dev/null 2>&1 &
( sleep 15 ) | ssh -p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=yes -o BatchMode=yes -o IdentitiesOnly=yes \
  -i /tmp/k -W localhost:8080 web-1@gateway >/dev/null 2>&1 &
w=$!
wait $ssh || true
echo "ssh ended"
kill $own $guard $w 2>/dev/null || true
wait $own $w 2>/dev/null || true
`
	cmd := stackCmd("compose", "run", "--rm", "-T", "client", "sh", "-c", script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	block := regexp.MustCompile(`(?s)<article class="session"(?: id="([a-z]+_[0-9a-zA-Z]+)")?>(.*?)</article>`)
	row := regexp.MustCompile(`(?s)<tr id="(ssh_[0-9a-f]{8})">(.*?)</tr>`)
	var idle, forwarding, sshW, localPort, stdio, ended bool
	deadline := time.Now().Add(90 * time.Second)
watch:
	for {
		select {
		case <-done:
			break watch
		default:
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			t.Fatalf("the client did not finish:\n%s", out.String())
		}
		_, logins := web.send("GET", "/tunnels/lists?tab=ssh", nil)
		for _, r := range row.FindAllStringSubmatch(logins, -1) {
			if strings.Contains(r[2], "<code>itest-page</code>") && !strings.Contains(r[2], `href="/tunnels`) {
				idle = true
			}
		}
		_, direct := web.send("GET", "/tunnels/lists?tab=direct", nil)
		for _, b := range block.FindAllStringSubmatch(direct, -1) {
			stdio = stdio || strings.Contains(b[2], "<code>airlock tunnel open</code>") && strings.Contains(b[2], "entry: direct")
			// OpenSSH's ssh -W sends origin port 65535: direct.
			sshW = sshW || strings.Contains(b[2], "<code>itest-page</code>") && strings.Contains(b[2], "<code>127.0.0.1:8080</code>")
		}
		_, fwd := web.send("GET", "/tunnels/lists?tab=forwarded", nil)
		localPort = localPort || strings.Contains(fwd, "entry: local port 127.0.0.1:15461")
		for _, b := range block.FindAllStringSubmatch(fwd, -1) {
			if !strings.Contains(b[2], "<code>itest-page</code>") {
				continue
			}
			if !strings.Contains(b[2], "client <code>OpenSSH") {
				t.Errorf("the login does not name its client:\n%s", b[2])
			}
			// End the -L session once its connection, the ssh -W one and
			// the two commands have been seen.
			if strings.Contains(b[2], "<code>127.0.0.1:8080</code>") && strings.HasPrefix(b[1], "ssh_") {
				forwarding = true
				if localPort && stdio && sshW && !ended {
					ended = true
					form := url.Values{"csrf": {csrf}, "id": {b[1]}, "tab": {"forwarded"}}
					req, _ := http.NewRequest("POST", webURL+"/tunnels/ssh/end", strings.NewReader(form.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					req.Header.Set("Origin", webOrigin)
					req.AddCookie(web.cookie)
					resp, err := web.client.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					resp.Body.Close()
					if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/tunnels/forwarded?notice=ssh-session-ended" {
						t.Fatalf("end session: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
					}
				}
			}
		}
		time.Sleep(300 * time.Millisecond)
	}
	for what, seen := range map[string]bool{"the idle login": idle, "the login's forwarded connection": forwarding,
		"the ssh -W connection under Direct": sshW, "the owner's command with its local port": localPort,
		"the agent's stdio command": stdio, "End session": ended} {
		if !seen {
			t.Errorf("never saw %s on the page", what)
		}
	}
	if s := out.String(); !strings.Contains(s, "ssh ended") || strings.Contains(s, "TIMEOUT") {
		t.Errorf("ssh was not stopped by End session:\n%s", s)
	}
	audit := cli(t, "audit", "tail", "--limit", "300", "--json")
	if !strings.Contains(audit, `"reason":"ended_by_owner"`) || !strings.Contains(audit, `"via":"ssh"`) || !strings.Contains(audit, `"via":"api"`) {
		t.Errorf("audit lacks the ended session or the ways in:\n%.3000s", audit)
	}
	if _, lists := web.send("GET", "/tunnels/lists?tab=ssh", nil); strings.Contains(lists, "itest-page") {
		t.Errorf("the ended login is still listed:\n%.3000s", lists)
	}
}
