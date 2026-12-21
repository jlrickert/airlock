package sshtransport

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// needShellTools skips where the server side of runner mode none cannot run
// (a system without timeout, such as an older macOS).
func needShellTools(t *testing.T) {
	t.Helper()
	for _, c := range []string{"timeout", "base64", "readlink", "find", "env"} {
		if _, err := exec.LookPath(c); err != nil {
			t.Skipf("no %s here", c)
		}
	}
}

func shellDef(t *testing.T, mod func(*spec.Definition)) *spec.Definition {
	t.Helper()
	f, maxLen := false, 200
	d := &spec.Definition{Name: "echo_args", Type: "shell", Description: "x",
		Params: spec.Schema{Type: "object", AdditionalProperties: &f, Properties: map[string]*spec.Property{
			"msg": {Type: "string", Pattern: "^(?s:.*)$", MaxLength: &maxLen, AllowLeadingDash: true},
		}},
		Args: []string{"one", "{msg}", "last"}}
	if mod != nil {
		mod(d)
	}
	return d
}

func (f *fixture) runShell(def *spec.Definition, body string, params map[string]any) (protocol.Response, error) {
	f.t.Helper()
	raw := map[string]json.RawMessage{}
	for k, v := range params {
		b, _ := json.Marshal(v)
		raw[k] = b
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return f.tr.Run(ctx, f.conn, protocol.Request{Op: protocol.OpRun, RequestID: "r1", Tool: def,
		Interpreter: []string{"/bin/sh", "{script}"}, Script: []byte(body), Params: raw, Vars: map[string]string{"SITE": "a b"}})
}

func TestShellCommandsAreConstantAndPortable(t *testing.T) {
	for name, c := range map[string]string{"setup": cmdShellSetup, "check": cmdShellCheck, "run": cmdShellRun, "stream": cmdShellStream} {
		inner, ok := strings.CutPrefix(c, "exec /bin/sh -c '")
		if !ok || !strings.HasSuffix(inner, "'") {
			t.Errorf("%s: not exec /bin/sh -c '...'", name)
			continue
		}
		inner = strings.TrimSuffix(inner, "'")
		// Inside single quotes: no quote to end them, no csh history, no
		// line break, and none of fish's two escapes. csh leaves "$!"
		// alone under -c, which is how sshd runs a command (checked with
		// tcsh), so the background pid is the one "!" allowed.
		for _, bad := range []string{"'", "!", "\n", `\\`, `\'`} {
			if bad == "!" {
				inner = strings.ReplaceAll(inner, "$!", "")
			}
			if strings.Contains(inner, bad) {
				t.Errorf("%s contains %q", name, bad)
			}
		}
	}
}

func TestEncodeLines(t *testing.T) {
	got := string(encodeLines("a b", "", "x\n"))
	if got != "YSBi\n\neAo=\n" {
		t.Fatalf("encodeLines = %q", got)
	}
}

func TestNoneMode(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	body := `printf '<%s>' "$0" "$@"; echo
env | grep -e '^AIRLOCK_' -e '^HOME=' -e '^SERVER_ONLY' | sort
read -r line || echo "stdin empty"
printf 'err\n' >&2
exit 3
`
	msg := "it's \"$(touch pwned)\" `id` $HOME -x\n\n"
	resp, err := f.runShell(shellDef(t, nil), body, map[string]any{"msg": msg})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.ExitCode != 3 || resp.TimedOut || resp.Truncated {
		t.Fatalf("response %+v error %+v", resp, resp.Error)
	}
	if want := "</dev/fd/3><one><" + msg + "><last>"; !strings.HasPrefix(resp.Stdout, want) {
		t.Fatalf("argv: got\n%q\nwant prefix\n%q", resp.Stdout, want)
	}
	for _, want := range []string{"AIRLOCK_PARAM_MSG=it's", "AIRLOCK_VAR_SITE=a b", "HOME=" + f.srv.home, "stdin empty"} {
		if !strings.Contains(resp.Stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, resp.Stdout)
		}
	}
	if strings.Contains(resp.Stdout, "SERVER_ONLY") {
		t.Errorf("the server's environment leaked into the script:\n%s", resp.Stdout)
	}
	if resp.Stderr != "err\n" {
		t.Errorf("stderr %q", resp.Stderr)
	}
	if _, err := os.Stat(filepath.Join(f.srv.home, "pwned")); err == nil {
		t.Fatal("a parameter was run as a command")
	}
	if got := f.homeEntries(); len(got) != 0 {
		t.Fatalf("runner mode none left %v in home", got)
	}

	// The second call reuses the login, the setup and the interpreter check.
	f.srv.ResetCommands()
	if _, err := f.runShell(shellDef(t, nil), "true\n", map[string]any{"msg": "x"}); err != nil {
		t.Fatal(err)
	}
	if cmds := f.srv.Commands(); len(cmds) != 1 || cmds[0] != cmdShellRun {
		t.Fatalf("second call commands %q", cmds)
	}
	f.checkCommands()
	for _, c := range f.srv.Commands() {
		if strings.Contains(c, "airlock-runner") || strings.Contains(c, ".airlock-run-") {
			t.Fatalf("runner mode none sent %q", c)
		}
	}
}

func TestNoneModeStderrAndRefusals(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	drop := shellDef(t, func(d *spec.Definition) { d.Stderr = spec.StderrDrop })
	resp, err := f.runShell(drop, "echo out; echo err >&2\n", map[string]any{"msg": "x"})
	if err != nil || resp.Stdout != "out\n" || resp.Stderr != "" {
		t.Fatalf("stderr drop: %+v %v", resp, err)
	}
	// Parameters are checked on airlockd, with the runner's codes.
	resp, err = f.runShell(shellDef(t, nil), "true\n", map[string]any{"msg": 5})
	if err != nil || resp.OK || resp.Error.Code != protocol.CodeInvalidParams {
		t.Fatalf("bad params: %+v %v", resp, err)
	}
	// Built-ins need the runner.
	resp, err = f.tr.Run(context.Background(), f.conn, protocol.Request{Op: protocol.OpBuiltin, Builtin: "read_file"})
	if err != nil || resp.OK || resp.Error.Code != protocol.CodeUnknownTool {
		t.Fatalf("built-in: %+v %v", resp, err)
	}
	// A missing interpreter is refused the way the runner refuses it.
	ctx := context.Background()
	resp, err = f.tr.Run(ctx, f.conn, protocol.Request{Op: protocol.OpRun, Tool: shellDef(t, nil), Script: []byte("true"),
		Interpreter: []string{"/nonexistent/sh", "{script}"}, Params: map[string]json.RawMessage{"msg": []byte(`"x"`)}})
	if err != nil || resp.OK || resp.Error.Code != protocol.CodeInterpreter || !strings.Contains(resp.Error.Message, "not installed") {
		t.Fatalf("missing interpreter: %+v %v", resp, err)
	}
	// So is one that is not root's.
	mine := filepath.Join(f.srv.home, "..", filepath.Base(f.srv.home)+"-sh")
	if err := os.WriteFile(mine, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Getuid() != 0 {
		resp, err = f.tr.Run(ctx, f.conn, protocol.Request{Op: protocol.OpRun, Tool: shellDef(t, nil), Script: []byte("true"),
			Interpreter: []string{filepath.Clean(mine), "{script}"}, Params: map[string]json.RawMessage{"msg": []byte(`"x"`)}})
		if err != nil || resp.OK || !strings.Contains(resp.Error.Message, "not owned by root") {
			t.Fatalf("user's interpreter: %+v %v", resp, err)
		}
	}
	f.checkCommands()
}

func TestNoneModeLimits(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	slow := shellDef(t, func(d *spec.Definition) { d.Timeout = spec.Duration(time.Second) })
	start := time.Now()
	resp, err := f.runShell(slow, "echo started; sleep 30 & sleep 30\n", map[string]any{"msg": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.TimedOut || resp.Stdout != "started\n" || time.Since(start) > 10*time.Second {
		t.Fatalf("timeout: %+v after %s", resp, time.Since(start))
	}

	small := shellDef(t, func(d *spec.Definition) { d.MaxOutput = 1024 })
	start = time.Now()
	resp, err = f.runShell(small, "while :; do echo yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy; done\n", map[string]any{"msg": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Truncated || len(resp.Stdout) != 1024 || time.Since(start) > 10*time.Second {
		t.Fatalf("cap: truncated=%v len=%d after %s", resp.Truncated, len(resp.Stdout), time.Since(start))
	}
}

func TestNoneModeTest(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	def, _, _ := spec.Starter("uptime", "shell")
	if _, err := f.st.SaveScript(def, []byte("uptime\n"), store.ScriptEdit{Mode: store.SaveCreate}); err != nil {
		t.Fatal(err)
	}
	conn, err := f.st.GetConnection("web-1")
	if err != nil {
		t.Fatal(err)
	}
	rep, err := f.tr.Test(context.Background(), conn)
	if err != nil {
		t.Fatal(err)
	}
	if rep.RunnerStatus != wire.RunnerNone || rep.Arch == "" || rep.Probe == nil || rep.DurationMS <= 0 ||
		len(rep.Probe.Interpreters) != 1 || rep.Probe.Interpreters[0].Path != "/bin/sh" || !rep.Probe.Interpreters[0].OK {
		t.Fatalf("report %+v probe %+v", rep, rep.Probe)
	}
	if got := f.homeEntries(); len(got) != 0 {
		t.Fatalf("test left %v in home", got)
	}
	f.checkCommands()
}

// A script that leaves a child running still ends when it exits: the
// child is killed, as the runner kills its process group.
func TestNoneModeBackgroundChild(t *testing.T) {
	needShellTools(t)
	f := setup(t, store.RunnerNone)
	def := shellDef(t, func(d *spec.Definition) { d.Timeout = spec.Duration(20 * time.Second) })
	start := time.Now()
	resp, err := f.runShell(def, "sleep 30 &\necho hi\n", map[string]any{"msg": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.TimedOut || resp.ExitCode != 0 || resp.Stdout != "hi\n" || time.Since(start) > 10*time.Second {
		t.Fatalf("%+v after %s", resp, time.Since(start))
	}
}

// What the account's startup files print comes before the mark and is
// dropped, whether or not it ends in a newline.
func TestAfterMark(t *testing.T) {
	for in, want := range map[string]string{
		shellMark + "\nout\n":                         "out\n",
		"Welcome to web-1\n" + shellMark + "\nout\n":  "out\n",
		"/home/banner\n" + shellMark + "\n/home/me\n": "/home/me\n",
		"\033]0;title\007" + shellMark + "\nout":      "out",
		"no mark\n":                                   "",
		shellMark + " not alone\n":                    "",
	} {
		got, ok := afterMark([]byte(in))
		if want == "" {
			if ok {
				t.Errorf("%q: found a mark", in)
			}
			continue
		}
		if !ok || string(got) != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}
