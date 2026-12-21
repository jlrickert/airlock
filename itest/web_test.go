//go:build integration

package itest

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// webOrigin is the GUI's base_url in dev/gateway/airlockd.json. The test
// reaches it on another port, so it sends the Origin a browser would.
const webOrigin = "http://localhost:8445"

// testWebSignIn signs in to the GUI with the password stack.sh set, then
// signs out with a CSRF-protected form post.
func testWebSignIn(t *testing.T) {
	pw, err := os.ReadFile(filepath.Join(stateDir, "owner.password"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var cookie *http.Cookie
	type reply struct {
		StatusCode int
		cookies    []*http.Cookie
	}
	send := func(method, path string, form url.Values) (reply, string) {
		t.Helper()
		var body io.Reader
		if form != nil {
			body = strings.NewReader(form.Encode())
		}
		req, _ := http.NewRequest(method, webURL+path, body)
		if form != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", webOrigin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return reply{resp.StatusCode, resp.Cookies()}, string(b)
	}

	if resp, _ := send("GET", "/", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("anonymous overview: %d", resp.StatusCode)
	}
	if resp, _ := send("POST", "/login", url.Values{"password": {"not the password"}}); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	resp, _ := send("POST", "/login", url.Values{"password": {strings.TrimSpace(string(pw))}})
	if resp.StatusCode != http.StatusSeeOther || len(resp.cookies) == 0 {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	cookie = resp.cookies[0]
	resp, page := send("GET", "/", nil)
	if resp.StatusCode != 200 || !strings.Contains(page, "Overview") || !strings.Contains(page, "unlocked") {
		t.Fatalf("overview: %d\n%s", resp.StatusCode, page)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on the overview")
	}
	if resp, _ := send("POST", "/logout", url.Values{}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("sign-out without CSRF: %d", resp.StatusCode)
	}
	if resp, _ := send("POST", "/logout", url.Values{"csrf": {m[1]}}); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("sign-out: %d", resp.StatusCode)
	}
	if resp, _ := send("GET", "/", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("overview after sign-out: %d", resp.StatusCode)
	}
}

// testGUISwitches turns airlockd's SSH endpoint off and on from the GUI and
// checks that plain ssh is refused in between.
func testGUISwitches(t *testing.T) {
	web := signInWeb(t)
	status, page := web.send("GET", "/security/ssh", nil)
	if status != 200 || !strings.Contains(page, "SSH endpoint") {
		t.Fatalf("ssh tab: %d\n%.2000s", status, page)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token on the SSH tab")
	}
	flip := func(sw string, on bool) {
		t.Helper()
		form := url.Values{"csrf": {m[1]}, "switch": {sw}}
		want := "/security/ssh?notice=ssh-" + sw + "-off"
		if on {
			form.Set("enabled", "on")
			want = "/security/ssh?notice=ssh-" + sw + "-on"
		}
		req, _ := http.NewRequest("POST", webURL+"/security/ssh-endpoint", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", webOrigin)
		req.AddCookie(web.cookie)
		resp, err := web.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != want {
			t.Fatalf("switch %s on=%v: %d to %q, want %q", sw, on, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	// One login attempt with a key registered for it; prints "login ok" or
	// "login refused".
	try := func() string {
		t.Helper()
		return compose(t, "run", "--rm", "-T", "client", "sh", "-c", `set -eu
ssh-keygen -q -t ed25519 -N '' -C switch -f /tmp/k
airlock sshkey create switch --file /tmp/k.pub >/dev/null
trap 'airlock sshkey delete switch >/dev/null' EXIT
ssh-keyscan -p 2222 -t ed25519 gateway 2>/dev/null > /tmp/kh || true
opts="-p 2222 -o UserKnownHostsFile=/tmp/kh -o StrictHostKeyChecking=no -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=10"
if printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | ssh $opts -i /tmp/k -W localhost:8080 web-1@gateway 2>&1 | grep -q 'hello from web-1'; then echo "login ok"; else echo "login refused"; fi
airlock status
`)
	}
	if out := try(); !strings.Contains(out, "login ok") {
		t.Fatalf("endpoint on:\n%s", out)
	}
	for _, sw := range []string{"endpoint", "keys"} {
		flip(sw, false)
		out := try()
		flip(sw, true)
		if !strings.Contains(out, "login refused") {
			t.Fatalf("%s off, yet a key logged in:\n%s", sw, out)
		}
		want := map[string]string{"endpoint": ", off", "keys": "certificates only"}[sw]
		if !strings.Contains(out, want) {
			t.Errorf("%s off: status lacks %q:\n%s", sw, want, out)
		}
	}
	if out := try(); !strings.Contains(out, "login ok") {
		t.Fatalf("endpoint back on without a restart:\n%s", out)
	}
}

// testConnectionFilters checks that the GUI's connection list filters by
// tag and words.
func testConnectionFilters(t *testing.T) {
	web := signInWeb(t)
	status, page := web.send("GET", "/connections?tag=no-runner&q=web+bare", nil)
	if status != 200 || !strings.Contains(page, `href="/connections/web-2-bare"`) || strings.Contains(page, `href="/connections/web-1"`) {
		t.Fatalf("filtered connections: %d\n%.3000s", status, page)
	}
	if status, page = web.send("GET", "/connections?q=no-such-thing-anywhere", nil); status != 200 || strings.Contains(page, `href="/connections/web-1"`) {
		t.Fatalf("a search that matches nothing lists web-1: %d", status)
	}
}

// testAgentShell checks the dev stack's agent shell: it holds an agent
// token as a saved token and nothing of the owner's, and Claude Code is
// installed in both shells without an API key in reach.
func testAgentShell(t *testing.T) {
	out := compose(t, "run", "--rm", "-T", "-e", "ANTHROPIC_API_KEY=sk-ant-must-not-arrive", "agent", "sh", "-c", `
for p in /dev-state /src; do [ -e $p ] && echo "LEAK: $p is mounted"; done
[ -e /config/airlock/session.json ] && echo "LEAK: an owner session"
env | grep -qi '^ANTHROPIC' && echo "LEAK: an Anthropic key in the environment"
airlock connection list >/dev/null 2>&1 && echo "LEAK: owner API works"
echo "cwd $(pwd)"
echo "mcp url $(jq -r .mcpServers.airlock.url .mcp.json) helper $(jq -r .mcpServers.airlock.headersHelper .mcp.json)"
airlock mcp headers | jq -r 'keys[0]'
airlock use
printf 'GET /hello.txt HTTP/1.0\r\n\r\n' | airlock tunnel open web-1 --port 8080 --stdio | grep 'hello from'
echo "claude $(claude --version)"
echo "statusline setting $(jq -r .statusLine.command /claude/settings.json)"
echo '{"model":{"display_name":"Test Model"},"workspace":{"current_dir":"/work"}}' | airlock-dev-statusline
echo "== cli"
airlock target list
airlock tool list | awk 'NR>1 {print "tool " $1}'
airlock tool show tail_log | grep -- '--lines'
[ -n "$(airlock tool run uptime --target web-1 2>/dev/null)" ] && echo "uptime ran"
echo "errors: $(airlock tool run tail_log --target web-1 --target web-2 -- --log errors --lines 3 2>/dev/null | wc -l) lines"
airlock --json tool run disk_report --target web-1 | jq -r '"disk data " + (.data | type) + " untrusted " + (.untrusted_content | tostring)'
airlock tool run tail_log --target web-1 -- --lines 3 2>&1; echo "missing param exit $?"
airlock tool run uptime --target no-such 2>&1; echo "unknown target exit $?"
echo "== role"
airlock --help | awk '/^Available Commands:/,/^$/ {print $1}' | grep -qx connection && echo "LEAK: help lists connection"
airlock --help | grep -q 'airlock tool run NAME --target T' && echo "help leads with the workflow"
airlock connection list 2>&1; echo "owner command exit $?"
airlock whoami
`)
	if strings.Contains(out, "LEAK") {
		t.Fatalf("the agent shell holds more than its token:\n%s", out)
	}
	for _, w := range []string{"cwd /work", "mcp url http://gateway:8443/mcp helper airlock mcp headers", "Authorization", "dev-agent", "hello from web-1", "(Claude Code)",
		"statusline setting /usr/local/bin/airlock-dev-statusline", "airlock AGENT", "token dev-agent @ gateway:8443 · Test Model · /work",
		"web-2-bare", "tool uptime", "tool read_file", "--lines", "uptime ran", "errors: 6 lines", "disk data object untrusted true",
		"missing param exit 1", "unknown target exit 4",
		"help leads with the workflow", "no permission: this needs the owner", "owner command exit 3", "saved agent token dev-agent at http://gateway:8443"} {
		if !strings.Contains(out, w) {
			t.Fatalf("missing %q in:\n%s", w, out)
		}
	}
	if strings.Contains(out, "tool list_targets") || strings.Contains(out, "web-1.") {
		t.Fatalf("the CLI shows more than MCP does:\n%s", out)
	}
	if help := cli(t, "--help"); !strings.Contains(help, "connection") || strings.Contains(help, "This machine uses saved token") {
		t.Errorf("the owner's help changed:\n%s", help)
	}
	if audit := cli(t, "audit", "tail", "--tool", "disk_report", "--limit", "5", "--json"); !strings.Contains(audit, `"actor":"dev-agent"`) {
		t.Errorf("the CLI's call is not audited under the agent's token:\n%.1500s", audit)
	}
	if out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `claude --version; env | grep -ci '^ANTHROPIC' || true
jq -c .statusLine /claude/settings.json
echo '{"model":{"display_name":"Test Model"},"workspace":{"current_dir":"/work"}}' | airlock-dev-statusline
[ -e /src ] && echo "the repo is mounted in the admin shell"
echo '{"statusLine":{"type":"command","command":"mine"},"theme":"dark"}' > /claude/settings.json`); !strings.Contains(out, "(Claude Code)") ||
		!strings.Contains(out, "airlock-dev-statusline") || !strings.Contains(out, "airlock ADMIN") || !strings.Contains(out, "owner @ gateway:8443 · Test Model · /work") || strings.Contains(out, "the repo is mounted") {
		t.Fatalf("the admin shell lacks Claude Code or its status line:\n%s", out)
	}
	// A status line chosen by hand in a shell survives the next start.
	if out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `jq -c . /claude/settings.json; rm /claude/settings.json`); !strings.Contains(out, `"command":"mine"`) || !strings.Contains(out, `"theme":"dark"`) {
		t.Fatalf("the entrypoint replaced a chosen status line:\n%s", out)
	}
}

// testTokenUse follows one token through both places it lives: created on
// the gateway and saved in the client in one step, used, seen as used in
// the GUI, then revoked on the gateway and found refused from the client.
func testTokenUse(t *testing.T) {
	out := compose(t, "run", "--rm", "-T", "client", "sh", "-c", `set -eu
airlock token create seen --connection web-1 --all-tools --save 2>/tmp/create.err
if grep -q alk_ /tmp/create.err; then echo "the secret was printed"; exit 1; fi
airlock token saved --check --json | jq -e '.[] | select(.name == "seen") | .check == "ok" and .server == "http://gateway:8443"' >/dev/null
airlock tool list --token-name seen | grep -q uptime
echo used`)
	if !strings.Contains(out, "used") {
		t.Fatalf("create, save and use:\n%s", out)
	}
	web := signInWeb(t)
	status, page := web.send("GET", "/tokens", nil)
	if status != 200 || !regexp.MustCompile(`(?s)/tokens/seen.*?from <code>[0-9a-f.:]+</code> \(mcp\)`).MatchString(page) {
		t.Fatalf("tokens list does not show the use: %d\n%.3000s", status, page)
	}
	status, page = web.send("GET", "/tokens/seen", nil)
	if status != 200 || !strings.Contains(page, "airlock token save seen --server http://gateway:8443 --token-stdin") ||
		!strings.Contains(page, `href="/audit?actor=seen"`) || strings.Contains(page, "GATEWAY") {
		t.Fatalf("token page: %d\n%.3000s", status, page)
	}
	out = compose(t, "run", "--rm", "-T", "client", "sh", "-c", `set -eu
airlock token revoke seen
airlock token saved --check --json | jq -e '.[] | select(.name == "seen") | .check == "refused"' >/dev/null
airlock token forget seen
! airlock token saved | grep -q seen
echo gone`)
	if !strings.Contains(out, "gone") {
		t.Fatalf("revoke, check and forget:\n%s", out)
	}
}

// webClient is a signed-in GUI session over plain HTTP.
type webClient struct {
	t      *testing.T
	client *http.Client
	cookie *http.Cookie
}

func signInWeb(t *testing.T) *webClient {
	t.Helper()
	pw, err := os.ReadFile(filepath.Join(stateDir, "owner.password"))
	if err != nil {
		t.Fatal(err)
	}
	c := &webClient{t: t, client: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	req, _ := http.NewRequest("POST", webURL+"/login", strings.NewReader(url.Values{"password": {strings.TrimSpace(string(pw))}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", webOrigin)
	resp, err := c.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || len(resp.Cookies()) == 0 {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	c.cookie = resp.Cookies()[0]
	return c
}

func (c *webClient) send(method, path string, form url.Values) (int, string) {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, webURL+path, body)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", webOrigin)
	}
	req.AddCookie(c.cookie)
	resp, err := c.client.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}
