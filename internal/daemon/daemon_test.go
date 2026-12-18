package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/api"
	"github.com/jlrickert/airlock/internal/vault"
)

func TestParseConfig(t *testing.T) {
	c, err := ParseConfig([]byte(`{"state_dir": "/var/lib/airlock", "listen": "127.0.0.1:8443"}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.LogLevel != "info" || c.Breaker() != time.Hour || c.DBPath() != "/var/lib/airlock/airlock.db" {
		t.Fatalf("%+v", c)
	}
	for _, bad := range []string{
		`{"state_dir": "rel", "listen": "127.0.0.1:1"}`,
		`{"state_dir": "/` + strings.Repeat("x", 100) + `", "listen": "127.0.0.1:1"}`,
		`{"state_dir": "/s", "listen": "0.0.0.0:8443"}`,
		`{"state_dir": "/s", "listen": "127.0.0.1:8443", "unknown": 1}`,
		`{"state_dir": "/s", "listen": "127.0.0.1:99999"}`,
		`{"state_dir": "/s", "listen": "127.0.0.1:1", "tls": {"cert": "x"}}`,
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, err := ParseConfig([]byte(`{"state_dir": "/s", "listen": "0.0.0.0:8443", "allow_plain_http": true}`)); err != nil {
		t.Error(err)
	}
	if d, err := ParseTTL("30d"); err != nil || d != 30*24*time.Hour {
		t.Errorf("30d = %v %v", d, err)
	}
	if _, err := ParseTTL("-1h"); err == nil {
		t.Error("negative ttl accepted")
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
	cfg := fmt.Sprintf(`{"state_dir": %q, "listen": "127.0.0.1:0", "audit_log": %q}`, filepath.Join(dir, "s"), filepath.Join(dir, "audit.jsonl"))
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
	ctx, cancel := context.WithCancel(context.Background())
	addrc := make(chan string, 1)
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() {
		done <- Serve(ctx, c, Options{Version: "test", Stderr: &lockedWriter{w: &logs}, Ready: func(a string) { addrc <- a }})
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
	code, body := get("/api/v1/status", owner)
	var st api.Status
	if code != 200 || json.Unmarshal(body, &st) != nil || st.Vault.Sealed || st.Tokens != 2 {
		t.Fatalf("status %d %s", code, body)
	}
	if code, _ := get("/api/v1/status", ""); code != 401 {
		t.Fatalf("unauthenticated api %d", code)
	}
	if code, _ := get("/mcp", owner); code != 401 {
		t.Fatalf("owner token on /mcp %d", code)
	}

	// Rekey over the socket, then serve again with the new key.
	if err := r.cmd(t, cfgPath, "", "vault", "rekey", "--generate-key"); err != nil {
		t.Fatalf("rekey: %v %s", err, r.err.String())
	}
	newKey := strings.TrimSpace(r.out.String())
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("serve returned %v", err)
	}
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
