package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
)

func allowAll(string) error { return nil }

func serve(t *testing.T, in string, cfg Config) protocol.Response {
	t.Helper()
	if cfg.CheckInterpreter == nil {
		cfg.CheckInterpreter = allowAll
	}
	if cfg.Home == "" {
		cfg.Home = t.TempDir()
	}
	var out bytes.Buffer
	if err := Serve(context.Background(), strings.NewReader(in), &out, cfg); err != nil {
		t.Fatal(err)
	}
	var resp protocol.Response
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("response not JSON: %v: %s", err, out.String())
	}
	return resp
}

func code(r protocol.Response) string {
	if r.Error == nil {
		return ""
	}
	return r.Error.Code
}

func TestRequestParsing(t *testing.T) {
	cases := map[string]struct{ in, code string }{
		"not json":      {`nope`, protocol.CodeBadRequest},
		"wrong version": {`{"v":2,"op":"probe"}`, protocol.CodeBadRequest},
		"unknown op":    {`{"v":1,"op":"shell"}`, protocol.CodeBadRequest},
		"unknown field": {`{"v":1,"op":"probe","command":"id"}`, protocol.CodeBadRequest},
		"trailing":      {`{"v":1,"op":"probe"} {"v":1}`, protocol.CodeBadRequest},
		"too large":     {`{"v":1,"op":"probe","request_id":"` + strings.Repeat("x", protocol.MaxRequest) + `"}`, protocol.CodeBadRequest},
		"run no tool":   {`{"v":1,"op":"run"}`, protocol.CodeBadRequest},
		"bad builtin":   {`{"v":1,"op":"builtin","builtin":"rm"}`, protocol.CodeUnknownTool},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := serve(t, c.in, Config{})
			if r.OK || code(r) != c.code {
				t.Fatalf("got ok=%v code=%q", r.OK, code(r))
			}
			if r.V != protocol.Version {
				t.Fatalf("response version %d", r.V)
			}
		})
	}
}

func TestProbe(t *testing.T) {
	r := serve(t, `{"v":1,"op":"probe","request_id":"r1","interpreters":["/bin/sh","/nope"]}`, Config{
		Version: "test",
		CheckInterpreter: func(p string) error {
			if p == "/nope" {
				return errors.New("not installed")
			}
			return nil
		},
	})
	if !r.OK || r.Probe == nil || r.RequestID != "r1" || r.Probe.Version != "test" {
		t.Fatalf("probe: %+v", r)
	}
	if !r.Probe.Interpreters[0].OK || r.Probe.Interpreters[1].OK {
		t.Fatalf("interpreters: %+v", r.Probe.Interpreters)
	}
	if len(r.Probe.Builtins) == 0 {
		t.Fatal("no builtins reported")
	}
}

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

func TestPrepareRun(t *testing.T) {
	cfg := Config{Home: "/home/u", CheckInterpreter: allowAll}
	_, perr := PrepareRun(runReq(t, echoDef, `{"v":"a b; $(id)","list":["x","-y"]}`, false), cfg)
	if perr == nil {
		t.Fatal("leading dash in array item accepted")
	}
	plan, perr := PrepareRun(runReq(t, echoDef, `{"v":"a b; $(id)","list":["x","y z"]}`, false), cfg)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	want := []string{"/bin/sh", spec.ScriptPath, "a b; $(id)", "x", "y z"}
	if strings.Join(plan.Argv, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("argv %q", plan.Argv)
	}
	if plan.Dir != "/home/u" {
		t.Fatalf("dir %q", plan.Dir)
	}
	plan, perr = PrepareRun(runReq(t, echoDef, `{"v":"a"}`, true), cfg)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	if plan.Argv[len(plan.Argv)-1] != "--dry" || !contains(plan.Env, "MODE=dry") || !contains(plan.Env, "AIRLOCK_DRY_RUN=1") {
		t.Fatalf("dry run not applied: %q %q", plan.Argv, plan.Env)
	}
}

func contains(ss []string, s string) bool { return slices.Contains(ss, s) }

func TestPrepareRunRefusals(t *testing.T) {
	cfg := Config{Home: "/h", CheckInterpreter: allowAll}
	noDry := strings.Replace(echoDef, `"dry_run":{"args":["--dry"],"env":{"MODE":"dry"}},`, "", 1)
	cases := map[string]struct {
		req  *protocol.Request
		code string
	}{
		"extra param": {runReq(t, echoDef, `{"v":"a","x":1}`, false), protocol.CodeInvalidParams},
		"missing":     {runReq(t, echoDef, `{}`, false), protocol.CodeInvalidParams},
		"dry unsupp":  {runReq(t, noDry, `{"v":"a"}`, true), protocol.CodeDryRunUnsupported},
		"bad def":     {runReq(t, strings.Replace(echoDef, `"additionalProperties":false`, `"additionalProperties":true`, 1), `{"v":"a"}`, false), protocol.CodeInvalidDefinition},
		"relative int": {func() *protocol.Request {
			r := runReq(t, echoDef, `{"v":"a"}`, false)
			r.Interpreter = []string{"sh", "{script}"}
			return r
		}(), protocol.CodeInterpreter},
		"no script ph": {func() *protocol.Request {
			r := runReq(t, echoDef, `{"v":"a"}`, false)
			r.Interpreter = []string{"/bin/sh", "-c", "id"}
			return r
		}(), protocol.CodeInterpreter},
		"empty script": {func() *protocol.Request { r := runReq(t, echoDef, `{"v":"a"}`, false); r.Script = nil; return r }(), protocol.CodeBadRequest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, perr := PrepareRun(c.req, cfg)
			if perr == nil || perr.Code != c.code {
				t.Fatalf("got %+v, want %s", perr, c.code)
			}
		})
	}
	_, perr := PrepareRun(runReq(t, echoDef, `{"v":"a"}`, false), Config{Home: "/h", CheckInterpreter: func(string) error { return errors.New("not owned by root") }})
	if perr == nil || perr.Code != protocol.CodeInterpreter {
		t.Fatalf("unsafe interpreter accepted: %+v", perr)
	}
}

func TestCheckInterpreterOwnership(t *testing.T) {
	dir := t.TempDir()
	w := filepath.Join(dir, "world")
	if err := os.WriteFile(w, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(w, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := CheckInterpreterOwnership(w); err == nil {
		t.Fatal("world-writable interpreter accepted")
	}
	if os.Getuid() != 0 {
		mine := filepath.Join(dir, "mine")
		_ = os.WriteFile(mine, []byte("x"), 0o755)
		if err := CheckInterpreterOwnership(mine); err == nil {
			t.Fatal("interpreter not owned by root accepted")
		}
	}
	if err := CheckInterpreterOwnership(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing interpreter accepted")
	}
	if err := CheckInterpreterOwnership("/bin/sh"); err != nil {
		t.Fatalf("/bin/sh rejected: %v", err)
	}
}

func TestCleanupEphemeral(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".airlock-run-0123456789abcdef0123456789abcdef")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "r")
	_ = os.WriteFile(exe, []byte("x"), 0o700)
	if !cleanupEphemeral(exe, home) {
		t.Fatal("not cleaned")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("folder left behind")
	}
	kept := filepath.Join(home, ".airlock")
	_ = os.Mkdir(kept, 0o700)
	keptExe := filepath.Join(kept, "airlock-runner")
	_ = os.WriteFile(keptExe, []byte("x"), 0o700)
	if cleanupEphemeral(keptExe, home) {
		t.Fatal("kept runner removed")
	}
	if _, err := os.Stat(keptExe); err != nil {
		t.Fatal("kept runner missing")
	}
	other := filepath.Join(t.TempDir(), ".airlock-run-0123456789abcdef0123456789abcdef")
	_ = os.Mkdir(other, 0o700)
	if cleanupEphemeral(filepath.Join(other, "r"), home) {
		t.Fatal("folder outside home treated as ephemeral")
	}
}
