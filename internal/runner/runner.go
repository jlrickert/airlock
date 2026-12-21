// Package runner is airlock-runner's logic: it reads one request, checks it,
// runs a script, and writes one response. It writes
// nothing on the server and never uses a shell.
package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"

	"github.com/jlrickert/airlock/internal/protocol"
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

func probe(req *protocol.Request, cfg Config) protocol.Response {
	p := &protocol.Probe{Version: cfg.Version, Arch: runtime.GOARCH}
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
