//go:build integration

package itest

import (
	"bufio"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testDeviceLogin runs airlock login's device flow against the gateway,
// approves it in the GUI over HTTP after a password sign-in, and uses the
// CLI session it gets.
func testDeviceLogin(t *testing.T) {
	cfg := t.TempDir()
	airlock := func(args ...string) *exec.Cmd {
		cmd := exec.Command(filepath.Join(root, "bin", "airlock"), args...)
		cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+cfg)
		return cmd
	}

	login := airlock("login", "--server", baseURL)
	stderr, err := login.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := login.Start(); err != nil {
		t.Fatal(err)
	}
	codes := make(chan string, 1)
	var printed strings.Builder
	go func() {
		re := regexp.MustCompile(`code ([B-Z]{4}-[B-Z]{4})`)
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			printed.WriteString(sc.Text() + "\n")
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				codes <- m[1]
			}
		}
	}()
	var code string
	select {
	case code = <-codes:
	case <-time.After(30 * time.Second):
		_ = login.Process.Kill()
		t.Fatal("airlock login printed no code")
	}

	web := signInWeb(t)
	status, page := web.send("GET", "/device?code="+code, nil)
	if status != http.StatusOK || !strings.Contains(page, code) {
		t.Fatalf("device page: %d\n%s", status, page)
	}
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page)
	if csrf == nil {
		t.Fatal("no CSRF token on the device page")
	}
	if status, _ := web.send("POST", "/device/approve", url.Values{"csrf": {csrf[1]}, "code": {code}}); status != http.StatusSeeOther {
		t.Fatalf("approve: %d", status)
	}

	done := make(chan error, 1)
	go func() { done <- login.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("login: %v\n%s", err, printed.String())
		}
	case <-time.After(30 * time.Second):
		_ = login.Process.Kill()
		t.Fatalf("login did not finish after approval\n%s", printed.String())
	}

	out, err := airlock("whoami").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "CLI session cli-") {
		t.Fatalf("whoami: %v\n%s", err, out)
	}
	if out, err := airlock("script", "list").CombinedOutput(); err != nil || !strings.Contains(string(out), "uptime") {
		t.Fatalf("script list with the CLI session: %v\n%s", err, out)
	}
	if out, err := airlock("logout").CombinedOutput(); err != nil {
		t.Fatalf("logout: %v\n%s", err, out)
	}
}
