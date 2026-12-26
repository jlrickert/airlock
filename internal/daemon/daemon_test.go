package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jlrickert/airlock/internal/vault"
	"github.com/jlrickert/airlock/internal/wire"
)

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig([]byte(`{"state_dir": "/var/lib/airlock", "api": {"listen": "127.0.0.1:8443"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "info" || c.Breaker() != time.Hour || c.DBPath() != "/var/lib/airlock/airlock.db" {
		t.Fatalf("%+v", c)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1", "public_url": "https://airlock.example.com:8443/"}}`)); err != nil || c.API.PublicURL == "" {
		t.Fatalf("public_url refused: %v", err)
	}
	for _, bad := range []string{
		`{"state_dir": "rel", "api": {"listen": "127.0.0.1:1"}}`,
		`{"state_dir": "/` + strings.Repeat("x", 100) + `", "api": {"listen": "127.0.0.1:1"}}`,
		`{"state_dir": "/s", "api": {"listen": "0.0.0.0:8443"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:8443"}, "unknown": 1}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:99999"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1", "tls": {"cert": "x"}}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1", "public_url": "airlock.example.com"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1", "public_url": "https://airlock.example.com/mcp"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1", "trusted_proxies": ["127.0.0.1"]}}`,
		webCfg(`"listen": "0.0.0.0:8444", "base_url": "https://a.example.com"`),
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "http://a.example.com"`),
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "https://10.0.0.1"`),
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "https://a.example.com/gui"`),
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "a.example.com"`),
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "https://a.example.com", "allowed_cidrs": ["nope"]`),
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"per_connection": -1}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"idle_timeout": "-1s"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "shells": {"per_connection": -1}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "recordings": {"retention": "-1d"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "recordings": {"dir": "rec"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": "2222"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": ":2222", "max_cert_ttl": "10s"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": ":2222", "max_cert_ttl": "9000h"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": ":2222", "allowed_cidrs": ["x"]}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "metrics": {"listen": "9464"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "metrics": {"listen": ":9464", "allowed_cidrs": ["10.0.0.0/33"]}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "metrics": {"listen": ":9464", "token": "x"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"lanes": 33}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"lanes": -1}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "outputs": {"ttl": "25h"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "outputs": {"max_size": "64MiB"}}`,
		`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "outputs": {"max_size": "32MiB", "max_memory": "16MiB"}}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "0.0.0.0:8443", "allow_plain_http": true}}`)); err != nil {
		t.Error(err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"per_connection": 4, "idle_timeout": "1h", "max_duration": "24h"}}`)); err != nil ||
		c.Tunnels.PerConnection != 4 || time.Duration(c.Tunnels.MaxDuration) != 24*time.Hour || c.TunnelLanes() != DefaultTunnelLanes {
		t.Errorf("tunnels: %+v %v", c, err)
	}
	if _, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "outputs": {"ttl": "2h", "max_size": "48MiB", "max_memory": "1GiB"}}`)); err != nil {
		t.Errorf("outputs: %v", err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "tunnels": {"lanes": 1}}`)); err != nil || c.TunnelLanes() != 1 {
		t.Errorf("tunnels.lanes 1 (off): %v", err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": ":2222"}}`)); err != nil || !c.SSHEndpoint.KeysAccepted() {
		t.Errorf("ssh_endpoint defaults: %v", err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "ssh_endpoint": {"listen": ":2222", "max_cert_ttl": "12h", "accept_keys": false}}`)); err != nil ||
		c.SSHEndpoint.KeysAccepted() || time.Duration(c.SSHEndpoint.MaxCertTTL) != 12*time.Hour {
		t.Errorf("ssh_endpoint certificates: %+v %v", c.SSHEndpoint, err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "shells": {"per_connection": 2, "max_duration": "1h"}, "recordings": {"max_size": "10MiB", "retention": "30d"}}`)); err != nil ||
		c.Shells.PerConnection != 2 || int64(c.Recordings.MaxSize) != 10<<20 || time.Duration(c.Recordings.Retention) != 30*24*time.Hour || c.RecordingsPath() != "/s/recordings" {
		t.Errorf("shells: %+v %v", c, err)
	}
	if c, err := ParseConfig([]byte(`{"state_dir": "/s", "api": {"listen": "127.0.0.1:1"}, "recordings": {"dir": "/var/log/airlock"}}`)); err != nil ||
		c.RecordingsPath() != "/var/log/airlock" {
		t.Errorf("recordings.dir: %v", err)
	}
	for _, good := range []string{
		webCfg(`"listen": "127.0.0.1:8444", "base_url": "http://localhost:8444"`),
		webCfg(`"listen": "0.0.0.0:8444", "base_url": "https://a.example.com:8444/", "tls": {"cert": "c", "key": "k"}, "allowed_cidrs": ["10.0.0.0/8"]`),
		webCfg(`"listen": "0.0.0.0:8444", "base_url": "https://a.example.com", "allow_plain_http": true, "trusted_proxies": ["127.0.0.1/32"]`),
	} {
		if _, err := ParseConfig([]byte(good)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

type run struct {
	out, err bytes.Buffer
}

func (r *run) cmd(t *testing.T, cfgPath, stdin string, args ...string) error {
	t.Helper()
	r.out.Reset()
	r.err.Reset()
	c := NewCommand("test", IO{In: strings.NewReader(stdin), Out: &r.out, Err: &r.err})
	c.SetArgs(append([]string{"--config", cfgPath}, args...))
	return c.ExecuteContext(context.Background())
}

func TestEndToEnd(t *testing.T) {
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv(vault.EnvKeyFile, "")
	os.Unsetenv(vault.EnvKey)
	// Unix socket paths are short; t.TempDir can be too long on macOS.
	dir, err := os.MkdirTemp("", "al")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cfgPath := filepath.Join(dir, "c.json")
	cfg := fmt.Sprintf(`{"state_dir": %q, "api": {"listen": "127.0.0.1:0"}, "audit_log": %q,
		"web": {"listen": "127.0.0.1:0", "base_url": "http://localhost:8444"},
		"ssh_endpoint": {"listen": "127.0.0.1:0"}, "metrics": {"listen": "127.0.0.1:0"}}`, filepath.Join(dir, "s"), filepath.Join(dir, "audit.jsonl"))
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	var r run

	if err := r.cmd(t, cfgPath, "", "init"); err == nil {
		t.Fatal("init without a secret source succeeded")
	}
	if err := r.cmd(t, cfgPath, "", "init", "--generate-key"); err != nil {
		t.Fatalf("init: %v %s", err, r.err.String())
	}
	key := strings.TrimSpace(r.out.String())
	if !vault.ParseSecret([]byte(key)).IsRaw() {
		t.Fatalf("printed key %q", key)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "s")); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v", fi.Mode().Perm())
	}
	if err := r.cmd(t, cfgPath, "", "init", "--generate-key"); err == nil {
		t.Fatal("second init succeeded")
	}

	// Direct path: daemon not running.
	if err := r.cmd(t, cfgPath, "", "owner", "token", "--name", "offline"); err != nil {
		t.Fatalf("offline token: %v", err)
	}

	// Serve.
	t.Setenv(vault.EnvKey, key)
	c, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Under a Type=notify unit, systemd waits for READY=1 before start
	// returns. (A short path: a unix socket name has a small limit.)
	nd, err := os.MkdirTemp("", "n")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(nd) })
	notify, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: filepath.Join(nd, "s"), Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer notify.Close()
	t.Setenv("NOTIFY_SOCKET", notify.LocalAddr().String())
	notified := func(want string) {
		t.Helper()
		_ = notify.SetReadDeadline(time.Now().Add(10 * time.Second))
		b := make([]byte, 64)
		n, err := notify.Read(b)
		if err != nil || string(b[:n]) != want {
			t.Fatalf("notify: got %q, %v; want %q", b[:n], err, want)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	webc := make(chan string, 1)
	sshc := make(chan string, 1)
	metc := make(chan string, 1)
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() {
		done <- Serve(ctx, c, Options{Version: "test", Stderr: &lockedWriter{w: &logs},
			Ready: func(a string) { addrc <- a }, WebReady: func(a string) { webc <- a },
			SSHReady: func(a string) { sshc <- a }, MetricsReady: func(a string) { metc <- a }})
	}()
	var addr string
	select {
	case addr = <-addrc:
	case err := <-done:
		t.Fatalf("serve: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not start")
	}
	if _, ok := os.LookupEnv(vault.EnvKey); ok {
		t.Error("vault key left in the environment")
	}
	notified("READY=1")
	base := "http://" + addr

	if err := r.cmd(t, cfgPath, "", "owner", "token", "--expires", "1h"); err != nil {
		t.Fatalf("owner token via socket: %v %s", err, r.err.String())
	}
	owner := strings.TrimSpace(r.out.String())

	get := func(path, token string) (int, []byte) {
		req, _ := http.NewRequest("GET", base+path, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b bytes.Buffer
		_, _ = b.ReadFrom(resp.Body)
		return resp.StatusCode, b.Bytes()
	}
	if code, _ := get("/healthz", ""); code != 200 {
		t.Fatalf("healthz %d", code)
	}
	if code, _ := get("/tunnel/web-1?port=5432", owner); code != http.StatusUpgradeRequired {
		t.Fatalf("tunnel endpoint without upgrade: %d", code)
	}
	// The SSH endpoint is up with a host key made on first start, and
	// status shows its fingerprint.
	sshAddr := <-sshc
	hk, err := os.ReadFile(c.SSHHostKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(c.SSHHostKeyPath()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("host key mode %v", fi.Mode().Perm())
	}
	signer, err := ssh.ParsePrivateKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	if _, body := get("/api/v1/status", owner); !strings.Contains(string(body), ssh.FingerprintSHA256(signer.PublicKey())) {
		t.Fatalf("status lacks the ssh endpoint: %s", body)
	}
	if nc, err := net.Dial("tcp", sshAddr); err != nil {
		t.Fatalf("ssh endpoint: %v", err)
	} else {
		banner := make([]byte, 15)
		_, _ = io.ReadFull(nc, banner)
		nc.Close()
		if string(banner) != "SSH-2.0-airlock" {
			t.Fatalf("ssh banner %q", banner)
		}
	}
	code, body := get("/api/v1/status", owner)
	var st wire.Status
	if code != 200 || json.Unmarshal(body, &st) != nil || st.Vault.Sealed || st.Tokens != 2 {
		t.Fatalf("status %d %s", code, body)
	}
	if code, _ := get("/api/v1/status", ""); code != 401 {
		t.Fatalf("unauthenticated api %d", code)
	}
	if code, _ := get("/mcp", owner); code != 401 {
		t.Fatalf("owner token on /mcp %d", code)
	}
	testWebOwner(t, &r, cfgPath, "http://"+<-webc)
	testOperations(t, &r, cfgPath, c, <-metc, sshAddr)
	testReopen(t, c)

	// Rekey over the socket, then serve again with the new key.
	if err := r.cmd(t, cfgPath, "", "vault", "rekey", "--generate-key"); err != nil {
		t.Fatalf("rekey: %v %s", err, r.err.String())
	}
	newKey := strings.TrimSpace(r.out.String())
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v", err)
	}
	notified("STOPPING=1")
	t.Setenv("NOTIFY_SOCKET", "")
	if _, err := os.Stat(c.SocketPath()); !os.IsNotExist(err) {
		t.Error("admin socket left behind")
	}
	t.Setenv(vault.EnvKey, key)
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	if err := Serve(ctx2, c, Options{Stderr: &bytes.Buffer{}}); err == nil || !strings.Contains(err.Error(), "wrong secret") {
		t.Fatalf("old key after rekey: %v", err)
	}
	// Direct rekey back with the new key from the environment.
	t.Setenv(vault.EnvKey, newKey)
	if err := r.cmd(t, cfgPath, "a long replacement passphrase\n", "vault", "rekey", "--new-secret-stdin"); err != nil {
		t.Fatalf("direct rekey: %v %s", err, r.err.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.jsonl")); err != nil {
		t.Error("audit log not created")
	}

	// Without a daemon, backups come from the file; status says none runs.
	direct := filepath.Join(dir, "direct.db")
	if err := r.cmd(t, cfgPath, "", "backup", "create", "--out", direct); err != nil {
		t.Fatalf("direct backup: %v %s", err, r.err.String())
	}
	if err := r.cmd(t, cfgPath, "", "backup", "check", "--in", direct); err != nil || !strings.Contains(r.out.String(), "backup ok") {
		t.Fatalf("check of the direct backup: %v %s", err, r.out.String())
	}
	if err := r.cmd(t, cfgPath, "", "status"); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("status without a daemon: %v", err)
	}
}

// testOperations covers the running daemon's operations: metrics,
// airlockd status and a backup over the admin socket.
func testOperations(t *testing.T, r *run, cfgPath string, c *Config, metricsAddr, sshAddr string) {
	t.Helper()
	resp, err := http.Get("http://" + metricsAddr + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`airlock_build_info{version="test"} 1`, "airlock_vault_sealed 0", "airlock_connections 0",
		"# TYPE airlock_tool_calls_total counter", "airlock_web_sessions "} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("metrics lack %q:\n%s", want, body)
		}
	}

	if err := r.cmd(t, cfgPath, "", "status"); err != nil {
		t.Fatalf("status: %v %s", err, r.err.String())
	}
	for _, want := range []string{"airlockd test, up ", "vault: unlocked", "api: 127.0.0.1:", "ssh endpoint: " + sshAddr + " (host key SHA256:",
		"metrics: " + metricsAddr, "web: 127.0.0.1:", "connections: 0, none blocked", "tunnels: 0 open, 0 grants"} {
		if !strings.Contains(r.out.String(), want) {
			t.Fatalf("status lacks %q:\n%s", want, r.out.String())
		}
	}
	if err := r.cmd(t, cfgPath, "", "status", "--json"); err != nil {
		t.Fatal(err)
	}
	var ds DaemonStatus
	if err := json.Unmarshal(r.out.Bytes(), &ds); err != nil || ds.Version != "test" || len(ds.Listeners) != 4 {
		t.Fatalf("status --json: %v %+v", err, ds)
	}

	dir := filepath.Dir(c.AuditLog)
	out := filepath.Join(dir, "live.db")
	if err := r.cmd(t, cfgPath, "", "backup", "create", "--out", out); err != nil {
		t.Fatalf("backup over the socket: %v %s", err, r.err.String())
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("backup file: %v %v", fi, err)
	}
	if _, err := os.Stat(out + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("temporary file left behind")
	}
	if sum := strings.Fields(r.out.String()); len(sum) != 2 || len(sum[0]) != 64 || sum[1] != out {
		t.Fatalf("backup output %q", r.out.String())
	}
	if err := r.cmd(t, cfgPath, "", "backup", "check", "--in", out); err != nil || !strings.Contains(r.out.String(), "backup ok:") {
		t.Fatalf("check: %v %s", err, r.out.String())
	}
	if err := r.cmd(t, cfgPath, "", "backup", "create", "--out", out); err == nil {
		t.Fatal("backup replaced a file without --force")
	}
	if err := r.cmd(t, cfgPath, "", "backup", "create", "--out", out, "--force"); err != nil {
		t.Fatalf("backup --force: %v", err)
	}
	junk := filepath.Join(dir, "junk.db")
	_ = os.WriteFile(junk, []byte("junk"), 0o600)
	if err := r.cmd(t, cfgPath, "", "backup", "check", "--in", junk); err == nil {
		t.Fatal("junk checked out")
	}
}

// testReopen checks that SIGHUP reopens the audit log after logrotate
// moved it aside.
func testReopen(t *testing.T, c *Config) {
	t.Helper()
	if err := os.Rename(c.AuditLog, c.AuditLog+".1"); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(c.AuditLog); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the audit log was not reopened")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// testWebOwner sets the owner password over the admin socket, signs in to
// the GUI with it, and checks that the session ends with a new password and
// with reset-factors.
func testWebOwner(t *testing.T, r *run, cfgPath, base string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	type reply struct {
		StatusCode int
		Header     http.Header
		cookies    []*http.Cookie
	}
	send := func(method, path, form string, cookie *http.Cookie) reply {
		req, _ := http.NewRequest(method, base+path, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://localhost:8444")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return reply{resp.StatusCode, resp.Header, resp.Cookies()}
	}
	login := func(pw string) *http.Cookie {
		resp := send("POST", "/login", "password="+pw, nil)
		if resp.StatusCode != http.StatusSeeOther || len(resp.cookies) == 0 {
			t.Fatalf("web sign-in: %d", resp.StatusCode)
		}
		return resp.cookies[0]
	}
	signedIn := func(c *http.Cookie) bool { return send("GET", "/", "", c).StatusCode == 200 }

	if resp := send("GET", "/login", "", nil); resp.StatusCode != 200 || resp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("web login page: %d", resp.StatusCode)
	}
	if err := r.cmd(t, cfgPath, "short\n", "owner", "set-password", "--password-stdin"); err == nil {
		t.Fatal("short password accepted")
	}
	if err := r.cmd(t, cfgPath, "first owner password\n", "owner", "set-password", "--password-stdin"); err != nil {
		t.Fatalf("set-password: %v %s", err, r.err.String())
	}
	c := login("first+owner+password")
	if !signedIn(c) {
		t.Fatal("web session not accepted")
	}
	if err := r.cmd(t, cfgPath, "second owner password\n", "owner", "set-password", "--password-stdin"); err != nil {
		t.Fatalf("set-password again: %v %s", err, r.err.String())
	}
	if signedIn(c) {
		t.Fatal("a new password left the session open")
	}
	if resp := send("POST", "/login", "password=first+owner+password", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password: %d", resp.StatusCode)
	}
	c = login("second+owner+password")
	if err := r.cmd(t, cfgPath, "", "owner", "reset-factors"); err != nil {
		t.Fatalf("reset-factors: %v %s", err, r.err.String())
	}
	if signedIn(c) {
		t.Fatal("reset-factors left the session open")
	}
}

type lockedWriter struct {
	mu sync.Mutex
	w  *bytes.Buffer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func webCfg(fields string) string {
	return `{"state_dir": "/s", "api": {"listen": "127.0.0.1:8443"}, "web": {` + fields + `}}`
}
