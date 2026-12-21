package protocol

import (
	"time"

	"github.com/jlrickert/airlock/internal/spec"
)

// Plan is a fully checked script run: what to execute and within what
// limits. airlock-runner makes one from each request it runs; airlockd
// makes one itself for a server without the runner, so a request means
// the same either way.
type Plan struct {
	Argv      []string
	Env       []string
	Dir       string
	Script    []byte
	Timeout   time.Duration
	MaxOutput int64
}

// Result is what running a plan produced.
type Result struct {
	ExitCode  int
	Stdout    []byte
	Stderr    []byte
	TimedOut  bool
	Truncated bool
}

// Response is the answer for a finished run of a tool with this
// definition, whose stderr setting decides whether stderr goes along.
func (r *Result) Response(def spec.Definition) Response {
	resp := Response{
		V: Version, OK: true,
		ExitCode: r.ExitCode, Stdout: string(r.Stdout),
		TimedOut: r.TimedOut, Truncated: r.Truncated,
	}
	failed := r.ExitCode != 0 || r.TimedOut
	if def.Stderr != spec.StderrDrop && (failed || def.Stderr != spec.StderrOnError) {
		resp.Stderr = string(r.Stderr)
	}
	return resp
}

// PlanRun checks a run request and turns it into a plan. home is the
// account's home folder, and interpreter says whether an interpreter may
// be run there.
func PlanRun(req *Request, home string, interpreter func(path string) error) (*Plan, *Error) {
	if req.Tool != nil && req.Tool.Stream {
		return nil, bad("a stream script runs only as a service")
	}
	return plan(req, home, interpreter)
}

// PlanStream checks a stream request and turns it into a plan.
func PlanStream(req *Request, home string, interpreter func(path string) error) (*Plan, *Error) {
	if req.Tool == nil || !req.Tool.Stream {
		return nil, bad("not a stream script")
	}
	if req.DryRun {
		return nil, &Error{Code: CodeDryRunUnsupported, Message: "a stream has no dry run"}
	}
	return plan(req, home, interpreter)
}

func plan(req *Request, home string, interpreter func(path string) error) (*Plan, *Error) {
	if req.Tool == nil {
		return nil, bad("missing tool")
	}
	def := req.Tool.WithDefaults()
	if err := def.Validate(); err != nil {
		return nil, &Error{Code: CodeInvalidDefinition, Message: err.Error()}
	}
	if len(req.Script) == 0 || len(req.Script) > spec.MaxScriptSize {
		return nil, bad("script is empty or too large")
	}
	if err := spec.CheckInterpreter(req.Interpreter); err != nil {
		return nil, &Error{Code: CodeInterpreter, Message: err.Error()}
	}
	if err := interpreter(req.Interpreter[0]); err != nil {
		return nil, &Error{Code: CodeInterpreter, Message: err.Error()}
	}
	argv := spec.SubstituteScript(req.Interpreter)
	if req.DryRun && def.DryRun == nil {
		return nil, &Error{Code: CodeDryRunUnsupported, Message: "this tool has no dry run"}
	}
	vals, err := def.Params.Validate(req.Params)
	if err != nil {
		return nil, &Error{Code: CodeInvalidParams, Message: err.Error()}
	}
	args, err := spec.Expand(def.Args, vals)
	if err != nil {
		return nil, &Error{Code: CodeInvalidParams, Message: err.Error()}
	}
	var dryEnv map[string]string
	if req.DryRun {
		extra, err := spec.Expand(def.DryRun.Args, vals)
		if err != nil {
			return nil, &Error{Code: CodeInvalidParams, Message: err.Error()}
		}
		args = append(args, extra...)
		dryEnv = def.DryRun.Env
	}
	env, err := spec.BuildEnv(home, def.Env, dryEnv, req.Vars, req.Secrets, vals, req.DryRun)
	if err != nil {
		return nil, bad(err.Error())
	}
	maxOut := int64(def.MaxOutput)
	if def.KeepOutput != spec.KeepNever && req.KeepOutput > maxOut {
		maxOut = min(req.KeepOutput, int64(spec.MaxKeepOutput))
	}
	return &Plan{
		Argv:      append(argv, args...),
		Env:       env,
		Dir:       home,
		Script:    req.Script,
		Timeout:   time.Duration(def.Timeout),
		MaxOutput: maxOut,
	}, nil
}
