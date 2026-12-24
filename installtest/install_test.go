//go:build installtest

// Package installtest checks a release on VM-like hosts:
// airlockd installed from the release tarball by docs/gateway.md's own commands
// under the hardened systemd unit, with TLS, and two OpenSSH servers whose
// authorized_keys is managed by root (Debian and AlmaLinux). See
// scripts/install-test.sh, which TestMain runs.
//
// Run with: mise run test:install. AIRLOCK_INSTALLTEST_KEEP=1 leaves the hosts up.
package installtest

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	apiURL     = "https://localhost:19443"
	webURL     = "https://localhost:19444"
	metricsURL = "http://127.0.0.1:19464/metrics"
	cfgPath    = "/etc/airlock/airlockd.json"
	banner     = "authorised use only"
)

var (
	root, dir string
	hostCIDR  string
	caPool    *x509.CertPool
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	root = filepath.Dir(wd)
	dir = filepath.Join(root, ".installtest")
	up := exec.Command(filepath.Join(root, "scripts", "install-test.sh"), "up")
	up.Stdout, up.Stderr = os.Stderr, os.Stderr
	if err := up.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "install-test.sh up:", err)
		return 1
	}
	if os.Getenv("AIRLOCK_INSTALLTEST_KEEP") != "1" {
		defer func() {
			if out, err := exec.Command(filepath.Join(root, "scripts", "install-test.sh"), "down").CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "install-test.sh down: %v\n%s", err, out)
			}
		}()
	}
	ca, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	caPool = x509.NewCertPool()
	caPool.AppendCertsFromPEM(ca)
	hc, err := os.ReadFile(filepath.Join(dir, "host_cidr"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	hostCIDR = strings.TrimSpace(string(hc))
	return m.Run()
}

// on runs a command as root on a host.
func on(t *testing.T, host, stdin string, args ...string) string {
	t.Helper()
	out, err := onErr(host, stdin, args...)
	if err != nil {
		t.Fatalf("%s: %s: %v\n%s", host, strings.Join(args, " "), err, out)
	}
	return out
}

func onErr(host, stdin string, args ...string) (string, error) {
	c := exec.Command(filepath.Join(root, "scripts", "install-test.sh"), append([]string{"on", host}, args...)...)
	c.Stdin = strings.NewReader(stdin)
	out, err := c.CombinedOutput()
	return string(out), err
}

// sh runs a shell script as root on a host.
func sh(t *testing.T, host, script string) string {
	t.Helper()
	return on(t, host, "", "sh", "-euc", script)
}

// cli runs the owner's airlock CLI on the client.
func cli(t *testing.T, args ...string) string {
	t.Helper()
	return on(t, "client", "", append([]string{"airlock"}, args...)...)
}

// footprint is scripts/footprint.sh run as ops on a server.
func footprint(t *testing.T, host string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "scripts", "footprint.sh"))
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(filepath.Join(root, "scripts", "install-test.sh"), "on", host,
		"runuser", "-u", "ops", "--", "sh", "-s", "--", "/etc/ssh/authorized_keys/%u")
	c.Stdin = bytes.NewReader(b)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		t.Fatalf("footprint %s: %v\n%s", host, err, errb.String())
	}
	if !strings.Contains(out.String(), "authorized_keys /etc/ssh/authorized_keys/ops ") {
		t.Fatalf("footprint %s lacks the managed authorized_keys:\n%s", host, out.String())
	}
	return out.String()
}

func tlsConfig() *tls.Config {
	return &tls.Config{RootCAs: caPool, ServerName: "localhost", MinVersion: tls.VersionTLS12}
}

func httpClient() *http.Client {
	return &http.Client{
		Transport:     &http.Transport{TLSClientConfig: tlsConfig()},
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 60; i++ {
		if f() {
			return
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// TestInstall runs the steps in order; later steps build on earlier ones.
func TestInstall(t *testing.T) {
	type step struct {
		name string
		f    func(*testing.T)
	}
	for _, step := range []step{
		{"unit", testUnit},
		{"tls", testTLS},
		{"gui", testGUI},
		{"acceptance", testAcceptance},
		{"tunnels", testTunnels},
		{"shells", testShells},
		{"databases", testDatabases},
		{"operations", testOperations},
		{"vault", testVault},
		{"journal", testJournal},
	} {
		if !t.Run(step.name, step.f) {
			t.Fatalf("stopping after %s", step.name)
		}
	}
}

// testUnit: the service runs under the deploy/ unit, its files are private
// and the sandbox scores well.
func testUnit(t *testing.T) {
	if got := strings.TrimSpace(on(t, "gw", "", "systemctl", "is-active", "airlockd")); got != "active" {
		t.Fatalf("airlockd is %s", got)
	}
	got := sh(t, "gw", "stat -c '%U:%G %a %n' /var/lib/airlock /var/lib/airlock/airlock.db /etc/airlock/vault.key /etc/airlock/tls/key.pem")
	for _, want := range []string{
		"airlock:airlock 700 /var/lib/airlock\n", "airlock:airlock 600 /var/lib/airlock/airlock.db\n",
		"root:root 600 /etc/airlock/vault.key\n", "root:airlock 640 /etc/airlock/tls/key.pem\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("want %q in:\n%s", want, got)
		}
	}
	sec := on(t, "gw", "", "systemd-analyze", "security", "--no-pager", "airlockd")
	m := regexp.MustCompile(`Overall exposure level for airlockd.service: ([0-9.]+)`).FindStringSubmatch(sec)
	if m == nil {
		t.Fatalf("no exposure level in:\n%s", sec)
	}
	score, _ := strconv.ParseFloat(m[1], 64)
	t.Logf("systemd-analyze security airlockd: %.1f", score)
	if score > 2.0 {
		t.Errorf("exposure %.1f, was 1.4 when this was written", score)
	}
	if out := sh(t, "gw", "sudo -u airlock airlockd config check --config "+cfgPath); !strings.Contains(out, "tls certificate: airlock.install.test, localhost, expires") {
		t.Errorf("config check:\n%s", out)
	}
	if out := sh(t, "gw", "sudo -u airlock airlockd status --config "+cfgPath); !strings.Contains(out, "vault: unlocked") {
		t.Errorf("status:\n%s", out)
	}
}

// testTLS: TLS 1.3 only on the API and GUI, no plain HTTP, metrics only
// from the allowed address.
func testTLS(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:19443", "127.0.0.1:19444"} {
		old := tlsConfig()
		old.MaxVersion = tls.VersionTLS12
		if c, err := tls.Dial("tcp", addr, old); err == nil {
			_ = c.Close()
			t.Errorf("%s accepted TLS 1.2", addr)
		}
		c, err := tls.Dial("tcp", addr, tlsConfig())
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		if v := c.ConnectionState().Version; v != tls.VersionTLS13 {
			t.Errorf("%s: TLS version %x", addr, v)
		}
		_ = c.Close()
	}
	resp, err := http.Get("http://127.0.0.1:19443/healthz")
	if err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("plain HTTP to the API: %d", resp.StatusCode)
		}
	}
	resp, err = httpClient().Get(apiURL + "/healthz")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("healthz: %v %v", resp, err)
	}
	_ = resp.Body.Close()

	if resp, err := http.Get(metricsURL); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("metrics from %s: %d, want 403", hostCIDR, resp.StatusCode)
		}
	}
	out := on(t, "client", "", "curl", "-fsS", "http://airlock.install.test:9464/metrics")
	if !strings.Contains(out, `airlock_build_info{version="0.0.0-dev"} 1`) || !strings.Contains(out, "airlock_vault_sealed 0") {
		t.Errorf("metrics from the client:\n%s", out)
	}
}

// testGUI: password sign-in over HTTPS with a __Host- cookie, HSTS and the
// CSP, then a CSRF-protected sign-out.
func testGUI(t *testing.T) {
	const pw = "install test owner password 7f3a"
	sh(t, "gw", "printf '%s\\n' '"+pw+"' | sudo -u airlock airlockd owner set-password --config "+cfgPath+" --password-stdin")
	c := httpClient()
	var cookie *http.Cookie
	type reply struct {
		StatusCode int
		Header     http.Header
		cookies    []*http.Cookie
	}
	send := func(method, path string, form string) (reply, string) {
		t.Helper()
		req, _ := http.NewRequest(method, webURL+path, strings.NewReader(form))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Origin", webURL)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return reply{resp.StatusCode, resp.Header, resp.Cookies()}, string(b)
	}
	resp, _ := send("GET", "/login", "")
	if resp.StatusCode != 200 {
		t.Fatalf("login page: %d", resp.StatusCode)
	}
	if resp.Header.Get("Strict-Transport-Security") == "" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("headers: %v", resp.Header)
	}
	resp, _ = send("POST", "/login", "password=wrong")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password: %d", resp.StatusCode)
	}
	resp, _ = send("POST", "/login", "password="+strings.ReplaceAll(pw, " ", "+"))
	if resp.StatusCode != http.StatusSeeOther || len(resp.cookies) == 0 {
		t.Fatalf("sign-in: %d", resp.StatusCode)
	}
	cookie = resp.cookies[0]
	if !strings.HasPrefix(cookie.Name, "__Host-") || !strings.Contains(resp.Header.Get("Set-Cookie"), "Secure") {
		t.Errorf("cookie %q", resp.Header.Get("Set-Cookie"))
	}
	_, page := send("GET", "/", "")
	if !strings.Contains(page, "unlocked") {
		t.Fatalf("overview:\n%s", page)
	}
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no CSRF token")
	}
	if resp, _ := send("POST", "/logout", ""); resp.StatusCode != http.StatusForbidden {
		t.Errorf("sign-out without CSRF: %d", resp.StatusCode)
	}
	if resp, _ := send("POST", "/logout", "csrf="+m[1]); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("sign-out: %d", resp.StatusCode)
	}
}

// testAcceptance is the plan's final acceptance: a credential placed by
// the servers' own key management, connections in every runner mode,
// tool calls through MCP with an agent token, then uninstall, and the
// servers' footprint unchanged.
func testAcceptance(t *testing.T) {
	before := map[string]string{"srv-1": footprint(t, "srv-1"), "srv-2": footprint(t, "srv-2")}

	pub := regexp.MustCompile(`ssh-ed25519 \S+`).FindString(cli(t, "credential", "create", "ops-key", "--type", "ssh_key"))
	if pub == "" {
		t.Fatal("no public key")
	}
	// Root on each server places the key, as configuration management would.
	for _, s := range []string{"srv-1", "srv-2"} {
		on(t, s, pub+"\n", "sh", "-euc", "cat > /etc/ssh/authorized_keys/ops; chmod 644 /etc/ssh/authorized_keys/ops")
		before[s] = footprint(t, s)
	}
	on(t, "client", "", "mkdir", "-p", "/root/tools")
	for _, src := range []string{filepath.Join(root, "dev", "fixtures", "tools"), filepath.Join(root, "dev", "installtest", "tools")} {
		if out, err := exec.Command(filepath.Join(root, "scripts", "engine.sh"), "cp", src+"/.", "airlock-inst-client:/root/tools/").CombinedOutput(); err != nil {
			t.Fatalf("copy tools: %v\n%s", err, out)
		}
	}
	cli(t, "script", "import", "--dir", "/root")
	fp := func(s string) string {
		return strings.Fields(on(t, s, "", "ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"))[1]
	}
	f1, f2 := fp("srv-1"), fp("srv-2")
	common := []string{"--user", "ops", "--credential", "ops-key", "--tag", "installtest"}
	cli(t, append([]string{"connection", "create", "srv-1", "--host", "srv-1", "--host-key-fingerprint", f1,
		"--root", "logs=/var/log/app", "--tunnel-port", "8080"}, common...)...)
	cli(t, append([]string{"connection", "create", "srv-2", "--host", "srv-2", "--host-key-fingerprint", f2,
		"--root", "logs=/var/log/app", "--runner-mode", "ephemeral"}, common...)...)
	cli(t, append([]string{"connection", "create", "srv-1-bare", "--host", "srv-1", "--host-key-fingerprint", f1,
		"--runner-mode", "none"}, common...)...)

	secret := regexp.MustCompile(`alk_\S+`).FindString(cli(t, "token", "create", "agent", "--tag", "installtest",
		"--all-tools", "--cidr", hostCIDR, "--expires", "1d"))
	if secret == "" {
		t.Fatal("no agent token")
	}
	// The token is bound to this machine's address: from the client it is refused.
	out := on(t, "client", "", "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Authorization: Bearer "+secret,
		"-H", "Content-Type: application/json", "-d", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, "https://airlock.install.test:8443/mcp")
	if out == "200" {
		t.Errorf("the agent token worked from outside its CIDR")
	}

	cs := connect(t, secret)
	tools, err := cs.ListTools(ctx(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	for _, want := range []string{"list_targets", "uptime", "tail_log", "restart_app", "read_file"} {
		if !strings.Contains(" "+strings.Join(names, " ")+" ", " "+want+" ") {
			t.Errorf("tools %v lack %s", names, want)
		}
	}

	body := call(t, cs, "uptime", map[string]any{"target": "srv-1"})
	if body["ok"] != true || !strings.Contains(body["stdout"].(string), "load average") || strings.Contains(body["stdout"].(string), banner) {
		t.Errorf("uptime on srv-1: %v", body)
	}
	body = call(t, cs, "tail_log", map[string]any{"targets": []string{"srv-1", "srv-2", "srv-1-bare"}, "log": "app", "lines": 3})
	rs, _ := body["results"].([]any)
	if len(rs) != 3 {
		t.Fatalf("fan-out: %v", body)
	}
	for _, r := range rs {
		m := r.(map[string]any)
		if m["ok"] != true || strings.Count(m["stdout"].(string), "\n") != 3 || strings.Contains(m["stdout"].(string), banner) {
			t.Errorf("fan-out result: %v", m)
		}
	}
	body = call(t, cs, "read_file", map[string]any{"target": "srv-2", "root": "logs", "path": "app.log"})
	if body["ok"] != true {
		t.Errorf("read_file on srv-2: %v", body)
	}
	for _, target := range []string{"srv-1", "srv-1-bare"} {
		body = call(t, cs, "restart_app", map[string]any{"target": target, "dry_run": true})
		if body["dry_run"] != true || strings.TrimSpace(body["stdout"].(string)) != "would restart app" {
			t.Errorf("dry run on %s: %v", target, body)
		}
	}
	if _, err := onErr("client", "", "airlock", "tool", "run", "read_file", "--connection", "srv-1-bare",
		"--param", "root=logs", "--param", "path=app.log"); err == nil {
		t.Errorf("a built-in ran on a runner-less connection")
	}

	// During use: kept mode left exactly the runner; the others nothing.
	if got := footprint(t, "srv-1"); got == before["srv-1"] || !strings.Contains(got, "./.airlock/airlock-runner") {
		t.Errorf("srv-1 in kept mode:\n%s", got)
	}
	if got := footprint(t, "srv-2"); got != before["srv-2"] {
		t.Errorf("srv-2 (ephemeral) changed:\n%s", diffLines(before["srv-2"], got))
	}
	cli(t, "connection", "uninstall", "srv-1")
	cli(t, "connection", "uninstall", "srv-2")
	for _, s := range []string{"srv-1", "srv-2"} {
		if got := footprint(t, s); got != before[s] {
			t.Errorf("%s after uninstall:\n%s", s, diffLines(before[s], got))
		}
	}
	// Every login was airlock's key; nothing was refused. OpenSSH 10 logs
	// logins as sshd-session.
	for _, s := range []string{"srv-1", "srv-2"} {
		log := on(t, s, "", "journalctl", "-t", "sshd", "-t", "sshd-session", "--no-pager", "-o", "cat")
		if !strings.Contains(log, "Accepted publickey for ops") {
			t.Errorf("%s: no login in the sshd log:\n%s", s, log)
		}
		for _, bad := range []string{"Failed publickey", "Failed password", "Invalid user", "authentication failure"} {
			if strings.Contains(log, bad) {
				t.Errorf("%s sshd log has %q:\n%s", s, bad, log)
			}
		}
	}
}

func connect(t *testing.T, secret string) *mcp.ClientSession {
	t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "installtest", Version: "1"}, nil)
	tr := &http.Transport{TLSClientConfig: tlsConfig()}
	cs, err := c.Connect(ctx(t), &mcp.StreamableClientTransport{
		Endpoint:   apiURL + "/mcp",
		HTTPClient: &http.Client{Transport: bearer{secret, tr}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

type bearer struct {
	token string
	next  http.RoundTripper
}

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

func call(t *testing.T, cs *mcp.ClientSession, name string, args map[string]any) map[string]any {
	t.Helper()
	res, err := cs.CallTool(ctx(t), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &body); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return body
}

func diffLines(a, b string) string {
	in := map[string]bool{}
	for _, l := range strings.Split(a, "\n") {
		in[l] = true
	}
	out := map[string]bool{}
	for _, l := range strings.Split(b, "\n") {
		out[l] = true
	}
	var d []string
	for _, l := range strings.Split(a, "\n") {
		if !out[l] {
			d = append(d, "- "+l)
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if !in[l] {
			d = append(d, "+ "+l)
		}
	}
	return strings.Join(d, "\n")
}

// testTunnels: a 32 MiB download through airlock tunnel open over TLS, and
// through the SSH endpoint with a registered key; the endpoint's host key
// matches what airlockd status shows.
func testTunnels(t *testing.T) {
	want := strings.Fields(on(t, "srv-1", "", "cat", "/srv/files/big.bin.sha256"))[0]
	before := footprint(t, "srv-1")
	out := sh(t, "client", `
airlock tunnel open srv-1 --port 8080 --listen 127.0.0.1:15080 >/tmp/tun.addr 2>/tmp/tun.err &
p=$!
i=0; until curl -sf http://127.0.0.1:15080/hello.txt >/dev/null 2>&1 || [ $i -ge 100 ]; do sleep 0.2; i=$((i+1)); done
curl -sf http://127.0.0.1:15080/big.bin | sha256sum
kill $p`)
	if !strings.Contains(out, want) {
		t.Errorf("tunnel open: got %q, want %s", out, want)
	}

	sh(t, "client", "rm -f /root/.ssh/me /root/.ssh/me.pub && mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/me")
	cli(t, "sshkey", "create", "me", "--file", "/root/.ssh/me.pub")
	out = sh(t, "client", `
rm -f /root/.ssh/known_hosts
ssh -i /root/.ssh/me -p 2222 -o StrictHostKeyChecking=accept-new -o ExitOnForwardFailure=yes \
  -N -L 15081:localhost:8080 srv-1@airlock.install.test 2>/tmp/ssh.err &
p=$!
i=0; until curl -sf http://127.0.0.1:15081/hello.txt >/dev/null 2>&1 || [ $i -ge 100 ]; do sleep 0.2; i=$((i+1)); done
curl -sf http://127.0.0.1:15081/big.bin | sha256sum
kill $p
ssh-keygen -lf /root/.ssh/known_hosts`)
	if !strings.Contains(out, want) {
		t.Errorf("ssh -L: got %q, want %s", out, want)
	}
	status := sh(t, "gw", "sudo -u airlock airlockd status --config "+cfgPath)
	fpr := regexp.MustCompile(`SHA256:[A-Za-z0-9+/]+`).FindString(status)
	if fpr == "" || !strings.Contains(out, fpr) {
		t.Errorf("endpoint host key: status %q, client saw:\n%s", fpr, out)
	}
	if _, err := onErr("client", "", "sh", "-c",
		"ssh -i /root/.ssh/me -p 2222 -o BatchMode=yes srv-1@airlock.install.test true"); err == nil {
		t.Errorf("the SSH endpoint ran a command")
	}

	// The tunnels were striped through a relay under the real sshd, and
	// uninstall stops it and leaves the home as it was.
	audit := cli(t, "audit", "tail", "--connection", "srv-1", "--limit", "100", "--json")
	if !regexp.MustCompile(`"type":"tunnel_open".*"lanes":([2-9]|[12][0-9]|3[0-2])[,}]`).MatchString(audit) {
		t.Errorf("no striped tunnel on srv-1:\n%.3000s", audit)
	}
	if got := footprint(t, "srv-1"); !strings.Contains(got, "./.airlock/relay-") {
		t.Errorf("no relay folder on srv-1:\n%s", got)
	}
	cli(t, "connection", "uninstall", "srv-1")
	if got := footprint(t, "srv-1"); got != before {
		t.Errorf("srv-1 after tunnels and uninstall:\n%s", diffLines(before, got))
	}
}

// testShells: a recorded command over HTTPS and over the SSH endpoint once
// srv-1 allows shells, transcripts private under the hardened unit, and
// logins with short-lived certificates set up the two ways the docs
// give: TrustedUserCAKeys on srv-2 (AlmaLinux) and a cert-authority line
// in srv-1's root-managed authorized_keys. Root on the servers installs
// both, never airlock; the servers' footprints are otherwise unchanged.
func testShells(t *testing.T) {
	before := map[string]string{"srv-1": footprint(t, "srv-1"), "srv-2": footprint(t, "srv-2")}

	if _, err := onErr("client", "", "airlock", "shell", "srv-1", "--", "true"); err == nil {
		t.Errorf("a shell opened on a connection that does not allow them")
	}
	cli(t, "connection", "update", "srv-1", "--allow-shell")
	if out := cli(t, "shell", "srv-1", "--", "uname", "-a"); !strings.Contains(out, "Linux srv-1") {
		t.Errorf("airlock shell srv-1 -- uname -a:\n%s", out)
	}
	if out, err := onErr("client", "", "airlock", "shell", "srv-1", "--", "exit 7"); err == nil || !strings.Contains(err.Error(), "7") {
		t.Errorf("exit code of a remote command: %v\n%s", err, out)
	}
	out := sh(t, "client", "ssh -i /root/.ssh/me -p 2222 -o BatchMode=yes srv-1@airlock.install.test 'id -un; hostname'")
	if !strings.Contains(out, "ops") || !strings.Contains(out, "srv-1") {
		t.Errorf("ssh command through the endpoint:\n%s", out)
	}
	// Transcripts: the airlock user's alone, written under ProtectSystem.
	files := sh(t, "gw", `find /var/lib/airlock/recordings -type f -name '*.cast' -printf '%U:%G %m %p\n'`)
	lines := strings.Split(strings.TrimSpace(files), "\n")
	if len(lines) < 3 {
		t.Errorf("want 3 transcripts, have:\n%s", files)
	}
	owner := strings.TrimSpace(sh(t, "gw", "id -u airlock")) + ":" + strings.TrimSpace(sh(t, "gw", "id -g airlock"))
	for _, l := range lines {
		if !strings.HasPrefix(l, owner+" 600 ") {
			t.Errorf("transcript not private to airlock: %s", l)
		}
	}
	if dirs := sh(t, "gw", "find /var/lib/airlock/recordings -type d ! -perm 700"); strings.TrimSpace(dirs) != "" {
		t.Errorf("recording folders open to others:\n%s", dirs)
	}
	list := cli(t, "recording", "list", "--connection", "srv-1")
	if !strings.Contains(list, "uname -a") || !strings.Contains(list, "sshkey:me") {
		t.Errorf("recording list:\n%s", list)
	}
	id := regexp.MustCompile(`rec_\S+`).FindString(list[strings.Index(list, "\n")+1:])
	if got := cli(t, "recording", "show", id); got == "" {
		t.Errorf("recording show %s printed nothing", id)
	}
	cli(t, "connection", "update", "srv-1", "--allow-shell=false")
	// Commands do not write shell history: home is as it was.
	if got := footprint(t, "srv-1"); got != before["srv-1"] {
		t.Errorf("srv-1 after the commands:\n%s", diffLines(before["srv-1"], got))
	}

	// Certificate logins. The CA's certificates only work from the gateway.
	ca := regexp.MustCompile(`ssh-ed25519 \S+ airlock-ca:ops-ca`).FindString(
		cli(t, "credential", "create", "ops-ca", "--type", "ssh_ca", "--ttl", "2m", "--source-address", "10.89.77.10"))
	if ca == "" {
		t.Fatal("no CA public key")
	}
	// srv-2: TrustedUserCAKeys, for every account. Root installs it.
	on(t, "srv-2", ca+"\n", "sh", "-euc", `cat > /etc/ssh/airlock_ca.pub; chmod 644 /etc/ssh/airlock_ca.pub
echo 'TrustedUserCAKeys /etc/ssh/airlock_ca.pub' > /etc/ssh/sshd_config.d/20-airlock-ca.conf
sshd -t && systemctl reload sshd`)
	// srv-1: a cert-authority line in the one account's authorized_keys.
	on(t, "srv-1", "cert-authority "+ca+"\n", "sh", "-euc", "cat >> /etc/ssh/authorized_keys/ops")
	before["srv-1"], before["srv-2"] = footprint(t, "srv-1"), footprint(t, "srv-2")

	cli(t, "connection", "update", "srv-2", "--credential", "ops-ca")
	cli(t, "connection", "update", "srv-1-bare", "--credential", "ops-ca")
	for _, c := range []string{"srv-2", "srv-1-bare"} {
		if out := cli(t, "tool", "run", "uptime", "--connection", c); !strings.Contains(out, "load average") {
			t.Errorf("uptime on %s with a certificate:\n%s", c, out)
		}
	}
	// The old key still works beside the CA (srv-1 keeps it).
	if out := cli(t, "tool", "run", "uptime", "--connection", "srv-1"); !strings.Contains(out, "load average") {
		t.Errorf("uptime on srv-1 with the key:\n%s", out)
	}
	cli(t, "connection", "uninstall", "srv-1")
	for s, conn := range map[string]string{"srv-1": "srv-1-bare", "srv-2": "srv-2"} {
		log := on(t, s, "", "journalctl", "-t", "sshd", "-t", "sshd-session", "--no-pager", "-o", "cat")
		if !strings.Contains(log, "ID airlock:"+conn+":") || !strings.Contains(log, "ED25519-CERT") {
			t.Errorf("%s: no certificate login for %s in the sshd log:\n%s", s, conn, log)
		}
		for _, bad := range []string{"Failed publickey", "Invalid user", "authentication failure", "not valid", "refused"} {
			if strings.Contains(log, bad) {
				t.Errorf("%s sshd log has %q:\n%s", s, bad, log)
			}
		}
		if got := footprint(t, s); got != before[s] {
			t.Errorf("%s after certificate logins:\n%s", s, diffLines(before[s], got))
		}
	}
	// The same certificate from anywhere but the gateway is refused: the
	// client cannot get one, so this is checked on the gateway's side only
	// by the unit tests; here the option is at least what sshd logged.
	if log := on(t, "srv-2", "", "journalctl", "-t", "sshd", "-t", "sshd-session", "--no-pager", "-o", "cat"); strings.Contains(log, "source-address") && strings.Contains(log, "not permitted") {
		t.Errorf("srv-2 refused the gateway's own address:\n%s", log)
	}
}

// testDatabases: with the client programs installed as on any gateway that
// moves databases, the service copies, backs up and restores them from
// inside its sandbox.
func testDatabases(t *testing.T) {
	sh(t, "gw", "apt-get update -qq && apt-get install -y -qq --no-install-recommends postgresql-client mariadb-client >/dev/null 2>&1")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(root, "dev", "target", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const pw = "install-test-db"
	on(t, "srv-1", "create role app login createdb password '"+pw+"';\ncreate database shop owner app;\n\\c shop\nset role app;\n"+read("shop.postgresql.sql"),
		"runuser", "-u", "postgres", "--", "psql", "-q", "-v", "ON_ERROR_STOP=1")
	on(t, "srv-1", "create database blog; create user app@127.0.0.1 identified by '"+pw+"'; grant all on *.* to app@127.0.0.1;\nuse blog;\n"+read("blog.mariadb.sql"),
		"mariadb")

	postgres := func(db string) string {
		return on(t, "srv-1", `select 'orders', count(*), md5(string_agg(o::text, ',' order by id)) from orders o
union all select 'order_items', count(*), md5(string_agg(i::text, ',' order by order_id, line)) from order_items i
union all select 'logins', count(*), md5(string_agg(l::text, ',' order by id)) from logins l
union all select 'users', count(*), md5(string_agg(u::text, ',' order by id)) from users u`,
			"runuser", "-u", "postgres", "--", "psql", "-tA", "-v", "ON_ERROR_STOP=1", "-d", db)
	}
	mariadb := func(db string) string {
		out := on(t, "srv-1", "checksum table users, posts, comments; select count(*) from comments;", "mariadb", "-N", db)
		return strings.ReplaceAll(out, db+".", "")
	}
	for _, e := range []struct {
		server, engine, db string
		rows               func(string) string
		spoil              []string
	}{
		{"pg", "postgresql", "shop", postgres, []string{"runuser", "-u", "postgres", "--", "psql", "-q", "-d", "dev_shop", "-c", "delete from order_items"}},
		{"maria", "mariadb", "blog", mariadb, []string{"mariadb", "dev_blog", "-e", "delete from comments"}},
	} {
		on(t, "client", pw+"\n", "airlock", "dbserver", "create", e.server, "--connection", "srv-1", "--engine", e.engine,
			"--user", "app", "--password-stdin")
		from, to := e.server+"/"+e.db, e.server+"/dev_"+e.db
		want := e.rows(e.db)
		cli(t, "database", "transfer", from, to, "--create-database")
		if got := e.rows("dev_" + e.db); got != want {
			t.Errorf("%s copied to %s:\n%s", from, to, diffLines(want, got))
		}
		backup := regexp.MustCompile(`bak_\w+`).FindString(cli(t, "database", "backup", from))
		if backup == "" {
			t.Fatalf("no backup of %s", from)
		}
		on(t, "srv-1", "", e.spoil...)
		if e.rows("dev_"+e.db) == want {
			t.Fatalf("%s is still whole", to)
		}
		cli(t, "backup", "restore", backup, "--to", to, "--replace")
		if got := e.rows("dev_" + e.db); got != want {
			t.Errorf("%s restored into %s:\n%s", backup, to, diffLines(want, got))
		}
	}
	// What is kept is for the service's account alone.
	if out := sh(t, "gw", "find /var/lib/airlock/backups -perm /077; find /var/lib/airlock/backups ! -user airlock"); out != "" {
		t.Errorf("backups others can reach:\n%s", out)
	}
}

// testOperations: audit log rotation by logrotate and reload, a renewed
// certificate by reload, the backup timer's unit, a restore drill.
func testOperations(t *testing.T) {
	cli(t, "tool", "run", "uptime", "--connection", "srv-1")
	sh(t, "gw", "logrotate -f /etc/logrotate.d/airlockd")
	cli(t, "tool", "run", "uptime", "--connection", "srv-2")
	got := sh(t, "gw", "ls /var/log/airlock; grep -c tool_call /var/log/airlock/audit.jsonl")
	if !strings.Contains(got, "audit.jsonl.1") || strings.HasSuffix(strings.TrimSpace(got), "\n0") {
		t.Errorf("after logrotate:\n%s", got)
	}

	// A renewed certificate is served after a reload, without a restart.
	pid := strings.TrimSpace(on(t, "gw", "", "systemctl", "show", "-p", "MainPID", "--value", "airlockd"))
	sh(t, "gw", `cd /root/ca
openssl req -newkey ed25519 -nodes -subj /CN=airlock.install.test -keyout key2.pem -out req2.pem 2>/dev/null
openssl x509 -req -in req2.pem -CA ca.pem -CAkey ca.key -days 7 -extfile ext -set_serial 4242 -out cert2.pem 2>/dev/null
install -m 644 cert2.pem /etc/airlock/tls/cert.pem
install -m 640 -g airlock key2.pem /etc/airlock/tls/key.pem
systemctl reload airlockd`)
	eventually(t, "the renewed certificate", func() bool {
		c, err := tls.Dial("tcp", "127.0.0.1:19443", tlsConfig())
		if err != nil {
			return false
		}
		defer c.Close()
		return c.ConnectionState().PeerCertificates[0].SerialNumber.Int64() == 4242
	})
	if now := strings.TrimSpace(on(t, "gw", "", "systemctl", "show", "-p", "MainPID", "--value", "airlockd")); now != pid {
		t.Errorf("reload restarted airlockd: %s -> %s", pid, now)
	}

	sh(t, "gw", "systemctl start airlockd-backup.service")
	backup := strings.TrimSpace(sh(t, "gw", "ls /var/lib/airlock-backups/airlock-*.db | tail -1"))
	if out := sh(t, "gw", "sudo -u airlock airlockd backup check --in "+backup); !strings.Contains(out, "connections") {
		t.Errorf("backup check:\n%s", out)
	}
	// Restore drill: a change after the backup is gone after the restore.
	cli(t, "credential", "create", "after-backup", "--type", "ssh_key")
	sh(t, "gw", "systemctl stop airlockd && install -o airlock -g airlock -m 600 "+backup+" /var/lib/airlock/airlock.db && systemctl start airlockd")
	eventually(t, "airlockd after the restore", func() bool {
		_, err := onErr("client", "", "airlock", "script", "show", "uptime")
		return err == nil
	})
	if _, err := onErr("client", "", "airlock", "credential", "show", "after-backup"); err == nil {
		t.Errorf("the restore kept a change made after the backup")
	}
	if out := cli(t, "tool", "run", "uptime", "--connection", "srv-2"); !strings.Contains(out, "exit 0") {
		t.Errorf("after the restore:\n%s", out)
	}
}

// testVault: without the systemd credential airlockd starts sealed and is
// unlocked from the CLI; with it again, a restart unseals by itself.
func testVault(t *testing.T) {
	sh(t, "gw", `mkdir -p /etc/systemd/system/airlockd.service.d
printf '[Service]\nLoadCredential=\n' > /etc/systemd/system/airlockd.service.d/sealed.conf
systemctl daemon-reload && systemctl restart airlockd`)
	eventually(t, "a sealed vault", func() bool {
		out, _ := onErr("gw", "", "sh", "-c", "sudo -u airlock airlockd status --config "+cfgPath)
		return strings.Contains(out, "vault: sealed")
	})
	if _, err := onErr("client", "", "airlock", "tool", "run", "uptime", "--connection", "srv-1"); err == nil {
		t.Errorf("a tool ran while sealed")
	}
	key := on(t, "gw", "", "cat", "/etc/airlock/vault.key")
	on(t, "client", key, "airlock", "vault", "unlock", "--secret-stdin")
	cli(t, "tool", "run", "uptime", "--connection", "srv-1")
	sh(t, "gw", "rm /etc/systemd/system/airlockd.service.d/sealed.conf && systemctl daemon-reload && systemctl restart airlockd")
	eventually(t, "an unsealed vault", func() bool {
		out, _ := onErr("gw", "", "sh", "-c", "sudo -u airlock airlockd status --config "+cfgPath)
		return strings.Contains(out, "vault: unlocked")
	})
}

// testJournal: nothing in airlockd's journal says the sandbox got in the way.
func testJournal(t *testing.T) {
	log := on(t, "gw", "", "journalctl", "-u", "airlockd", "-u", "airlockd-backup", "--no-pager", "-o", "cat")
	for _, bad := range []string{"SIGSYS", "status=31", "226/NAMESPACE", "Operation not permitted", "level=ERROR", "panic"} {
		if strings.Contains(log, bad) {
			t.Errorf("journal has %q:\n%s", bad, log)
		}
	}
}
