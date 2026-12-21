//go:build linux

package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
)

const echoDef = `{"name":"echo_args","type":"shell","description":"x",
  "args":["{v}","{list...}"],
  "dry_run":{"args":["--dry"],"env":{"MODE":"dry"}},
  "params":{"type":"object","additionalProperties":false,"required":["v"],"properties":{
    "v":{"type":"string","pattern":"(?s)^.*$","maxLength":200},
    "list":{"type":"array","maxItems":4,"items":{"type":"string","pattern":"(?s)^.*$","maxLength":200}}}}}`

func runReq(t *testing.T, def string, params string, dry bool) *protocol.Request {
	t.Helper()
	var d spec.Definition
	if err := json.Unmarshal([]byte(def), &d); err != nil {
		t.Fatal(err)
	}
	var p map[string]json.RawMessage
	if params != "" {
		if err := json.Unmarshal([]byte(params), &p); err != nil {
			t.Fatal(err)
		}
	}
	return &protocol.Request{V: 1, Op: protocol.OpRun, Tool: &d, Interpreter: []string{"/bin/sh", "{script}"},
		Script: []byte("echo hi\n"), Params: p, DryRun: dry}
}

func runScriptReq(t *testing.T, def, params, script string, dry bool) protocol.Response {
	t.Helper()
	req := runReq(t, def, params, dry)
	req.Script = []byte(script)
	b, _ := json.Marshal(req)
	return serve(t, string(b), Config{CheckInterpreter: CheckInterpreterOwnership})
}

func TestArgumentsStayWhole(t *testing.T) {
	payloads := []string{"a b", `"q"`, "'s'", "x; touch /tmp/pwned", "$(id)", "`id`", "a\nb", "${HOME}", "*", "a|b&c>d"}
	for _, pl := range payloads {
		params, _ := json.Marshal(map[string]any{"v": pl, "list": []string{pl}})
		r := runScriptReq(t, echoDef, string(params), `for a in "$@"; do printf '<%s>' "$a"; done`, false)
		if !r.OK || r.ExitCode != 0 {
			t.Fatalf("%q: %+v", pl, r)
		}
		want := "<" + pl + "><" + pl + ">"
		if r.Stdout != want {
			t.Fatalf("payload %q printed %q, want %q", pl, r.Stdout, want)
		}
	}
	if _, err := os.Stat("/tmp/pwned"); err == nil {
		t.Fatal("injection ran")
	}
}

func TestScriptIsSealed(t *testing.T) {
	r := runScriptReq(t, echoDef, `{"v":"x"}`,
		`if printf 'tamper' >> /dev/fd/3 2>/dev/null; then echo writable; else echo sealed; fi
if printf 'tamper' > /dev/fd/3 2>/dev/null; then echo truncatable; else echo sealed; fi`, false)
	if r.Stdout != "sealed\nsealed\n" {
		t.Fatalf("script fd not sealed: %q %q", r.Stdout, r.Stderr)
	}
}

func TestEnvironmentAndStdin(t *testing.T) {
	t.Setenv("SECRET_FROM_PARENT", "leak")
	r := runScriptReq(t, echoDef, `{"v":"x"}`, `env | sort; echo "pwd=$(pwd)"; if read -r line; then echo "stdin=$line"; else echo stdin=empty; fi`, false)
	if strings.Contains(r.Stdout, "SECRET_FROM_PARENT") {
		t.Fatalf("parent environment leaked: %s", r.Stdout)
	}
	for _, want := range []string{"PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C.UTF-8", "AIRLOCK_PARAM_V=x", `AIRLOCK_PARAMS={"v":"x"}`, "stdin=empty"} {
		if !strings.Contains(r.Stdout, want) {
			t.Fatalf("missing %q in:\n%s", want, r.Stdout)
		}
	}
	lines := 0
	for l := range strings.SplitSeq(r.Stdout, "\n") {
		if strings.Contains(l, "=") && !strings.HasPrefix(l, "pwd=") && !strings.HasPrefix(l, "stdin=") {
			lines++
		}
	}
	// PATH, LANG, HOME, AIRLOCK_PARAM_V, AIRLOCK_PARAMS, plus what sh adds itself (PWD, SHLVL, _).
	if lines > 9 {
		t.Fatalf("environment not cleared:\n%s", r.Stdout)
	}
}

func TestTimeoutKillsTheGroup(t *testing.T) {
	old := KillGrace
	KillGrace = 500 * time.Millisecond
	defer func() { KillGrace = old }()
	pidFile := filepath.Join(t.TempDir(), "pid")
	def := strings.Replace(echoDef, `"name":"echo_args"`, `"name":"echo_args","timeout":"1s"`, 1)
	start := time.Now()
	r := runScriptReq(t, def, `{"v":"`+pidFile+`"}`, `sleep 300 & echo $! > "$1"; trap '' TERM; sleep 300`, false)
	if !r.TimedOut {
		t.Fatalf("not timed out: %+v", r)
	}
	if time.Since(start) > 10*time.Second {
		t.Fatal("timeout took too long")
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	time.Sleep(200 * time.Millisecond)
	if alive(pid) {
		t.Fatalf("background child %d still alive", pid)
	}
}

func TestBackgroundChildKilledAfterExit(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	r := runScriptReq(t, echoDef, `{"v":"`+pidFile+`"}`, `sleep 300 & echo $! > "$1"; exit 0`, false)
	if !r.OK || r.TimedOut {
		t.Fatalf("%+v", r)
	}
	if time.Duration(r.DurationMS)*time.Millisecond > time.Second {
		t.Fatalf("waited %dms for a background child", r.DurationMS)
	}
	b, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	time.Sleep(200 * time.Millisecond)
	if pid == 0 || alive(pid) {
		t.Fatalf("leftover child %d still alive", pid)
	}
}

// alive reports whether a process exists and is not a zombie. Containers
// without an init leave killed orphans as unreaped zombies.
func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	fields := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	return len(fields) > 0 && fields[0] != "Z"
}

func TestOutputLimits(t *testing.T) {
	def := strings.Replace(echoDef, `"name":"echo_args"`, `"name":"echo_args","max_output":"1KiB"`, 1)
	r := runScriptReq(t, def, `{"v":"x"}`, `head -c 5000 /dev/zero | tr '\0' a; head -c 3000 /dev/zero | tr '\0' b >&2`, false)
	if !r.Truncated || len(r.Stdout) != 1024 || len(r.Stderr) != 1024 {
		t.Fatalf("truncated=%v stdout=%d stderr=%d", r.Truncated, len(r.Stdout), len(r.Stderr))
	}
}

func TestExitCodeAndStderrModes(t *testing.T) {
	r := runScriptReq(t, echoDef, `{"v":"x"}`, `echo out; echo err >&2; exit 3`, false)
	if r.ExitCode != 3 || r.Stderr != "err\n" || r.Stdout != "out\n" {
		t.Fatalf("%+v", r)
	}
	drop := strings.Replace(echoDef, `"name":"echo_args"`, `"name":"echo_args","stderr":"drop"`, 1)
	if r := runScriptReq(t, drop, `{"v":"x"}`, `echo err >&2; exit 1`, false); r.Stderr != "" {
		t.Fatalf("drop: %q", r.Stderr)
	}
	onErr := strings.Replace(echoDef, `"name":"echo_args"`, `"name":"echo_args","stderr":"on_error"`, 1)
	if r := runScriptReq(t, onErr, `{"v":"x"}`, `echo err >&2; exit 0`, false); r.Stderr != "" {
		t.Fatalf("on_error success: %q", r.Stderr)
	}
	if r := runScriptReq(t, onErr, `{"v":"x"}`, `echo err >&2; exit 2`, false); r.Stderr != "err\n" {
		t.Fatalf("on_error failure: %q", r.Stderr)
	}
}

func TestDryRunReachesScript(t *testing.T) {
	r := runScriptReq(t, echoDef, `{"v":"x"}`, `echo "$@ $AIRLOCK_DRY_RUN $MODE"`, true)
	if r.Stdout != "x --dry 1 dry\n" {
		t.Fatalf("%q", r.Stdout)
	}
}

func TestContextCancelStops(t *testing.T) {
	old := KillGrace
	KillGrace = 200 * time.Millisecond
	defer func() { KillGrace = old }()
	req := runReq(t, echoDef, `{"v":"x"}`, false)
	req.Script = []byte("sleep 300")
	plan, perr := protocol.PlanRun(req, t.TempDir(), allowAll)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	res, err := Execute(ctx, plan)
	if err != nil || !res.TimedOut {
		t.Fatalf("%+v %v", res, err)
	}
}
