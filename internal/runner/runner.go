// Package runner is airlock-runner's logic: it reads one request, checks it,
// runs a script or a built-in tool, and writes one response. It writes
// nothing on the server and never uses a shell.
package runner

import (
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
	req, perr := protocol.ReadRequest(in)
	if perr != nil {
		return protocol.Fail(req.RequestID, perr.Code, perr.Message)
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

func runScript(ctx context.Context, req *protocol.Request, cfg Config) protocol.Response {
	plan, perr := protocol.PlanRun(req, cfg.Home, cfg.CheckInterpreter)
	if perr != nil {
		return protocol.Response{Error: perr}
	}
	res, err := Execute(ctx, plan)
	if err != nil {
		return protocol.Fail(req.RequestID, protocol.CodeInternal, err.Error())
	}
	return res.Response(req.Tool.WithDefaults())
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
	out, truncated, next, err := RunBuiltin(ctx, req.Builtin, vals, req.Roots)
	if err != nil {
		if be, ok := errors.AsType[*BuiltinError](err); ok {
			return protocol.Fail(req.RequestID, be.Code, be.Message)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return protocol.Response{OK: true, ExitCode: -1, TimedOut: true}
		}
		return protocol.Fail(req.RequestID, protocol.CodeInternal, err.Error())
	}
	return protocol.Response{OK: true, Stdout: out, Truncated: truncated, NextOffset: next}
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
