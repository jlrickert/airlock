// Package runner is airlock-runner's logic: it reads one request, checks it,
// runs a script or a built-in tool, and writes one response. It writes
// nothing on the server and never uses a shell.
package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
)

// Config is the runner's environment.
type Config struct {
	Home    string
	Version string
	// CheckInterpreter decides whether an interpreter may be run. Tests
	// replace it; the default requires a root-owned file nobody else can
	// write.
	CheckInterpreter func(path string) error
}

// Plan is a fully checked script run.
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

// Serve reads one request from in, handles it and writes one response to out.
func Serve(ctx context.Context, in io.Reader, out io.Writer, cfg Config) error {
	resp := handle(ctx, in, cfg)
	resp.V = protocol.Version
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(resp)
}

func handle(ctx context.Context, in io.Reader, cfg Config) protocol.Response {
	if cfg.CheckInterpreter == nil {
		cfg.CheckInterpreter = CheckInterpreterOwnership
	}
	data, err := io.ReadAll(io.LimitReader(in, protocol.MaxRequest+1))
	if err != nil {
		return protocol.Fail("", protocol.CodeBadRequest, "could not read the request")
	}
	if len(data) > protocol.MaxRequest {
		return protocol.Fail("", protocol.CodeBadRequest, "request too large")
	}
	var req protocol.Request
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return protocol.Fail("", protocol.CodeBadRequest, "request is not valid JSON")
	}
	if dec.More() {
		return protocol.Fail(req.RequestID, protocol.CodeBadRequest, "trailing data after the request")
	}
	if req.V != protocol.Version {
		return protocol.Fail(req.RequestID, protocol.CodeBadRequest, fmt.Sprintf("unsupported protocol version %d", req.V))
	}
	start := time.Now()
	var resp protocol.Response
	switch req.Op {
	case protocol.OpRun:
		resp = runScript(ctx, &req, cfg)
	case protocol.OpBuiltin:
		resp = runBuiltin(ctx, &req)
	case protocol.OpProbe:
		resp = probe(&req, cfg)
	default:
		resp = protocol.Fail(req.RequestID, protocol.CodeBadRequest, fmt.Sprintf("unknown op %q", req.Op))
	}
	resp.RequestID = req.RequestID
	resp.DurationMS = time.Since(start).Milliseconds()
	return resp
}

// PrepareRun checks a run request and turns it into a plan. It is separate
// from execution so it can be tested on any system.
func PrepareRun(req *protocol.Request, cfg Config) (*Plan, *protocol.Error) {
	if req.Tool == nil {
		return nil, &protocol.Error{Code: protocol.CodeBadRequest, Message: "missing tool"}
	}
	def := req.Tool.WithDefaults()
	if err := def.Validate(); err != nil {
		return nil, &protocol.Error{Code: protocol.CodeInvalidDefinition, Message: err.Error()}
	}
	if len(req.Script) == 0 || len(req.Script) > spec.MaxScriptSize {
		return nil, &protocol.Error{Code: protocol.CodeBadRequest, Message: "script is empty or too large"}
	}
	if err := spec.CheckInterpreter(req.Interpreter); err != nil {
		return nil, &protocol.Error{Code: protocol.CodeInterpreter, Message: err.Error()}
	}
	if err := cfg.CheckInterpreter(req.Interpreter[0]); err != nil {
		return nil, &protocol.Error{Code: protocol.CodeInterpreter, Message: err.Error()}
	}
	argv := spec.SubstituteScript(req.Interpreter)
	if req.DryRun && def.DryRun == nil {
		return nil, &protocol.Error{Code: protocol.CodeDryRunUnsupported, Message: "this tool has no dry run"}
	}
	vals, err := def.Params.Validate(req.Params)
	if err != nil {
		return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: err.Error()}
	}
	args, err := spec.Expand(def.Args, vals)
	if err != nil {
		return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: err.Error()}
	}
	var dryEnv map[string]string
	if req.DryRun {
		extra, err := spec.Expand(def.DryRun.Args, vals)
		if err != nil {
			return nil, &protocol.Error{Code: protocol.CodeInvalidParams, Message: err.Error()}
		}
		args = append(args, extra...)
		dryEnv = def.DryRun.Env
	}
	env, err := spec.BuildEnv(cfg.Home, def.Env, dryEnv, req.Vars, vals, req.DryRun)
	if err != nil {
		return nil, &protocol.Error{Code: protocol.CodeBadRequest, Message: err.Error()}
	}
	return &Plan{
		Argv:      append(argv, args...),
		Env:       env,
		Dir:       cfg.Home,
		Script:    req.Script,
		Timeout:   time.Duration(def.Timeout),
		MaxOutput: int64(def.MaxOutput),
	}, nil
}

func runScript(ctx context.Context, req *protocol.Request, cfg Config) protocol.Response {
	plan, perr := PrepareRun(req, cfg)
	if perr != nil {
		return protocol.Response{Error: perr}
	}
	res, err := Execute(ctx, plan)
	if err != nil {
		return protocol.Fail(req.RequestID, protocol.CodeInternal, err.Error())
	}
	def := req.Tool.WithDefaults()
	stderr := string(res.Stderr)
	switch def.Stderr {
	case spec.StderrDrop:
		stderr = ""
	case spec.StderrOnError:
		if res.ExitCode == 0 && !res.TimedOut {
			stderr = ""
		}
	}
	return protocol.Response{
		OK:        true,
		ExitCode:  res.ExitCode,
		Stdout:    string(res.Stdout),
		Stderr:    stderr,
		TimedOut:  res.TimedOut,
		Truncated: res.Truncated,
	}
}

func runBuiltin(ctx context.Context, req *protocol.Request) protocol.Response {
	tool, ok := builtin.Get(req.Builtin)
	if !ok {
		return protocol.Fail(req.RequestID, protocol.CodeUnknownTool, fmt.Sprintf("unknown built-in %q", req.Builtin))
	}
	if req.DryRun {
		return protocol.Fail(req.RequestID, protocol.CodeDryRunUnsupported, "built-in tools have no dry run")
	}
	vals, err := tool.Params.Validate(req.Params)
	if err != nil {
		return protocol.Fail(req.RequestID, protocol.CodeInvalidParams, err.Error())
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(spec.DefaultTimeout))
	defer cancel()
	out, truncated, err := RunBuiltin(ctx, req.Builtin, vals, req.Roots)
	if err != nil {
		if be, ok := errors.AsType[*BuiltinError](err); ok {
			return protocol.Fail(req.RequestID, be.Code, be.Message)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return protocol.Response{OK: true, ExitCode: -1, TimedOut: true}
		}
		return protocol.Fail(req.RequestID, protocol.CodeInternal, err.Error())
	}
	return protocol.Response{OK: true, Stdout: out, Truncated: truncated}
}

// BuiltinError is a refusal with a protocol error code.
type BuiltinError struct{ Code, Message string }

func (e *BuiltinError) Error() string { return e.Message }

func probe(req *protocol.Request, cfg Config) protocol.Response {
	p := &protocol.Probe{Version: cfg.Version, Arch: runtime.GOARCH, Builtins: builtin.Names()}
	for _, path := range req.Interpreters {
		st := protocol.InterpreterStatus{Path: path, OK: true}
		if err := cfg.CheckInterpreter(path); err != nil {
			st.OK, st.Reason = false, err.Error()
		}
		p.Interpreters = append(p.Interpreters, st)
	}
	return protocol.Response{OK: true, Probe: p}
}

// HomeDir is the account's home folder, falling back to the working folder.
func HomeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	wd, _ := os.Getwd()
	return wd
}
