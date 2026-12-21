package protocol

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/spec"
)

func allowAll(string) error { return nil }

const echoDef = `{"name":"echo_args","type":"shell","description":"x",
  "args":["{v}","{list...}"],
  "dry_run":{"args":["--dry"],"env":{"MODE":"dry"}},
  "params":{"type":"object","additionalProperties":false,"required":["v"],"properties":{
    "v":{"type":"string","pattern":"(?s)^.*$","maxLength":200},
    "list":{"type":"array","maxItems":4,"items":{"type":"string","pattern":"(?s)^.*$","maxLength":200}}}}}`

func runReq(t *testing.T, def string, params string, dry bool) *Request {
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
	return &Request{V: 1, Op: OpRun, Tool: &d, Interpreter: []string{"/bin/sh", "{script}"},
		Script: []byte("echo hi\n"), Params: p, DryRun: dry}
}

func TestPlanRun(t *testing.T) {
	_, perr := PlanRun(runReq(t, echoDef, `{"v":"a b; $(id)","list":["x","-y"]}`, false), "/home/u", allowAll)
	if perr == nil {
		t.Fatal("leading dash in array item accepted")
	}
	plan, perr := PlanRun(runReq(t, echoDef, `{"v":"a b; $(id)","list":["x","y z"]}`, false), "/home/u", allowAll)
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
	plan, perr = PlanRun(runReq(t, echoDef, `{"v":"a"}`, true), "/home/u", allowAll)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	if plan.Argv[len(plan.Argv)-1] != "--dry" || !contains(plan.Env, "MODE=dry") || !contains(plan.Env, "AIRLOCK_DRY_RUN=1") {
		t.Fatalf("dry run not applied: %q %q", plan.Argv, plan.Env)
	}
	req := runReq(t, echoDef, `{"v":"a"}`, false)
	req.Secrets = map[string]string{"PGPASSWORD": "pw"}
	if plan, perr = PlanRun(req, "/home/u", allowAll); perr != nil || !contains(plan.Env, "AIRLOCK_SECRET_PGPASSWORD=pw") {
		t.Fatalf("secret not in env: %v %v", plan, perr)
	}
}

func contains(ss []string, s string) bool { return slices.Contains(ss, s) }

func TestPlanRunRefusals(t *testing.T) {
	noDry := strings.Replace(echoDef, `"dry_run":{"args":["--dry"],"env":{"MODE":"dry"}},`, "", 1)
	cases := map[string]struct {
		req  *Request
		code string
	}{
		"extra param": {runReq(t, echoDef, `{"v":"a","x":1}`, false), CodeInvalidParams},
		"missing":     {runReq(t, echoDef, `{}`, false), CodeInvalidParams},
		"dry unsupp":  {runReq(t, noDry, `{"v":"a"}`, true), CodeDryRunUnsupported},
		"bad def":     {runReq(t, strings.Replace(echoDef, `"additionalProperties":false`, `"additionalProperties":true`, 1), `{"v":"a"}`, false), CodeInvalidDefinition},
		"relative int": {func() *Request {
			r := runReq(t, echoDef, `{"v":"a"}`, false)
			r.Interpreter = []string{"sh", "{script}"}
			return r
		}(), CodeInterpreter},
		"no script ph": {func() *Request {
			r := runReq(t, echoDef, `{"v":"a"}`, false)
			r.Interpreter = []string{"/bin/sh", "-c", "id"}
			return r
		}(), CodeInterpreter},
		"empty script": {func() *Request { r := runReq(t, echoDef, `{"v":"a"}`, false); r.Script = nil; return r }(), CodeBadRequest},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, perr := PlanRun(c.req, "/home/u", allowAll)
			if perr == nil || perr.Code != c.code {
				t.Fatalf("got %+v, want %s", perr, c.code)
			}
		})
	}
	_, perr := PlanRun(runReq(t, echoDef, `{"v":"a"}`, false), "/home/u", func(string) error { return errors.New("not owned by root") })
	if perr == nil || perr.Code != CodeInterpreter {
		t.Fatalf("unsafe interpreter accepted: %+v", perr)
	}
}

// KeepOutput raises the capture cap, up to spec.MaxKeepOutput, unless the
// tool says keep_output never.
func TestPlanRunKeepOutput(t *testing.T) {
	for _, c := range []struct {
		keep, def string
		ask       int64
		want      int64
	}{
		{"", "", 0, int64(spec.DefaultMaxOutput)},
		{"", "", 32 << 20, 32 << 20},
		{"", "", 1 << 30, int64(spec.MaxKeepOutput)},
		{"", "", 1024, int64(spec.DefaultMaxOutput)}, // never below max_output
		{spec.KeepNever, "never", 32 << 20, int64(spec.DefaultMaxOutput)},
		{spec.KeepAlways, "always", 32 << 20, 32 << 20},
	} {
		def := echoDef
		if c.keep != "" {
			def = strings.Replace(def, `{`, `{"keep_output":"`+c.keep+`",`, 1)
		}
		req := runReq(t, def, `{"v":"a"}`, false)
		req.KeepOutput = c.ask
		plan, perr := PlanRun(req, "/home/u", allowAll)
		if perr != nil {
			t.Fatal(perr.Message)
		}
		if plan.MaxOutput != c.want {
			t.Errorf("keep_output %q, asked %d: cap %d, want %d", c.def, c.ask, plan.MaxOutput, c.want)
		}
	}
}

const streamDef = `{"name":"db_dump","type":"shell","description":"x","stream":true,
  "args":["{db}"],
  "params":{"type":"object","additionalProperties":false,"required":["db"],"properties":{
    "db":{"type":"string","enum":["app","copy"]}}}}`

func streamReq(t *testing.T, params, script string) Request {
	t.Helper()
	req := *runReq(t, streamDef, params, false)
	req.Script = []byte(script)
	return req
}

func TestPlanStream(t *testing.T) {
	req := streamReq(t, `{"db":"app"}`, "cat")
	plan, perr := PlanStream(&req, "/home/u", allowAll)
	if perr != nil {
		t.Fatal(perr.Message)
	}
	if plan.Argv[len(plan.Argv)-1] != "app" || plan.Timeout <= 0 {
		t.Fatalf("plan = %+v", plan)
	}
	// The same script is refused as a tool, and a tool as a stream.
	if _, perr := PlanRun(&req, "/home/u", allowAll); perr == nil {
		t.Error("a stream script ran as a tool")
	}
	tool := *runReq(t, echoDef, `{"v":"x"}`, false)
	tool.Script = []byte("true")
	if _, perr := PlanStream(&tool, "/home/u", allowAll); perr == nil {
		t.Error("a tool ran as a stream")
	}
	bad := streamReq(t, `{"db":"prod"}`, "cat")
	if _, perr := PlanStream(&bad, "/home/u", allowAll); perr == nil || perr.Code != CodeInvalidParams {
		t.Errorf("param outside the schema: %+v", perr)
	}
}

func TestResultResponse(t *testing.T) {
	for _, c := range []struct {
		mode   string
		res    Result
		stderr string
	}{
		{spec.StderrReturn, Result{Stderr: []byte("warn")}, "warn"},
		{spec.StderrDrop, Result{ExitCode: 1, Stderr: []byte("warn")}, ""},
		{spec.StderrOnError, Result{Stderr: []byte("warn")}, ""},
		{spec.StderrOnError, Result{ExitCode: 3, Stderr: []byte("warn")}, "warn"},
		{spec.StderrOnError, Result{TimedOut: true, Stderr: []byte("warn")}, "warn"},
	} {
		c.res.Stdout = []byte("out")
		r := c.res.Response(spec.Definition{Stderr: c.mode})
		if !r.OK || r.V != Version || r.Stdout != "out" || r.Stderr != c.stderr || r.ExitCode != c.res.ExitCode || r.TimedOut != c.res.TimedOut {
			t.Errorf("%s %+v: %+v", c.mode, c.res, r)
		}
	}
}
