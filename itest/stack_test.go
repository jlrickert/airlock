//go:build integration

// Package itest runs airlock end to end against the compose stack: airlockd
// in a container and two OpenSSH targets. It starts its own stack (project
// airlock-itest on 127.0.0.1:18443, 18444 and 18422, state in .itest/) so it never touches
// the dev stack, seeds it with dev/fixtures through the CLI, and removes it
// afterwards unless AIRLOCK_ITEST_KEEP=1.
//
// Run with: mise run itest (podman or docker; AIRLOCK_ENGINE picks).
package itest

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	project = "airlock-itest"
	port    = "18443"
	baseURL = "http://127.0.0.1:" + port
	webPort = "18444"
	sshPort = "18422"
	// metricsURL is the gateway's Prometheus listener.
	metricsPort = "18464"
	metricsURL  = "http://127.0.0.1:" + metricsPort + "/metrics"
	webURL      = "http://127.0.0.1:" + webPort
)

var (
	root     string // repository root
	stateDir string // the stack's .itest folder
	cfgDir   string // XDG_CONFIG_HOME for the host CLI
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
	stateDir = filepath.Join(root, ".itest")
	if _, err := os.Stat(filepath.Join(root, "bin", "airlock")); err != nil {
		fmt.Fprintln(os.Stderr, "bin/airlock is missing; run mise run build (mise run itest does)")
		return 1
	}
	if cfgDir, err = os.MkdirTemp("", "airlock-itest-cfg"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(cfgDir) }()

	keep := os.Getenv("AIRLOCK_ITEST_KEEP") == "1"
	// Start from an empty database; keys in .itest are reused.
	_, _ = stack("reset")
	if !keep {
		defer func() {
			if out, err := stack("reset"); err != nil {
				fmt.Fprintf(os.Stderr, "teardown: %v\n%s", err, out)
			}
			_ = os.RemoveAll(stateDir)
		}()
	}
	for _, step := range [][]string{{"up"}, {"seed"}} {
		if out, err := stack(step...); err != nil {
			fmt.Fprintf(os.Stderr, "stack %s: %v\n%s", step[0], err, out)
			if logs, _ := stack("compose", "logs", "--tail", "50"); logs != "" {
				fmt.Fprintln(os.Stderr, logs)
			}
			return 1
		}
	}
	owner, err := os.ReadFile(filepath.Join(stateDir, "owner.token"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if out, err := cliIn(bytes.NewReader(owner), "login", "--server", baseURL, "--token-stdin"); err != nil {
		fmt.Fprintf(os.Stderr, "login: %v\n%s", err, out)
		return 1
	}
	return m.Run()
}

func stackCmd(args ...string) *exec.Cmd {
	cmd := exec.Command(filepath.Join(root, "scripts", "stack.sh"), args...)
	cmd.Env = append(os.Environ(),
		"AIRLOCK_STACK_PROJECT="+project,
		"AIRLOCK_STACK_PORT="+port,
		"AIRLOCK_STACK_WEB_PORT="+webPort,
		"AIRLOCK_STACK_SSH_PORT="+sshPort,
		"AIRLOCK_STACK_METRICS_PORT="+metricsPort,
		"AIRLOCK_STACK_DIR="+stateDir,
		"PODMAN_COMPOSE_WARNING_LOGS=false",
	)
	return cmd
}

// stack runs scripts/stack.sh against the itest stack and returns its
// combined output, for steps whose output is only shown on failure.
func stack(args ...string) (string, error) {
	out, err := stackCmd(args...).CombinedOutput()
	return string(out), err
}

// compose runs a compose command in the itest project and returns its
// stdout; engines print notices on stderr.
func compose(t *testing.T, args ...string) string {
	t.Helper()
	cmd := stackCmd(append([]string{"compose"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("compose %v: %v\n%s%s", args, err, out, stderr.String())
	}
	return string(out)
}

// onTarget runs a shell command as root on a target container.
func onTarget(t *testing.T, target, script string) string {
	t.Helper()
	return compose(t, "exec", "-T", target, "sh", "-c", script)
}

// cli runs the host's airlock CLI, logged in to the itest gateway.
func cli(t *testing.T, args ...string) string {
	t.Helper()
	out, err := cliIn(nil, args...)
	if err != nil {
		t.Fatalf("airlock %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func cliIn(stdin *bytes.Reader, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(root, "bin", "airlock"), args...)
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+cfgDir)
	if stdin != nil {
		cmd.Stdin = stdin
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// waitHealthy waits for the gateway after a restart.
func waitHealthy(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(baseURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatal("gateway did not become healthy")
}

// homeListing lists the deploy user's home on a target.
func homeListing(t *testing.T, target string) []string {
	t.Helper()
	out := onTarget(t, target, "cd /home/deploy && find . -mindepth 1 | sort")
	return strings.Fields(out)
}

// eventually retries f until it returns true or the timeout passes.
func eventually(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func ctx(t *testing.T) context.Context {
	c, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	return c
}

func mustJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, s)
	}
	return m
}
