package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/shell"
	"github.com/jlrickert/airlock/internal/store"
)

const (
	maxCommand            = shell.MaxCommand
	defaultCommandTimeout = 30 * time.Second
	maxCommandTimeout     = 10 * time.Minute
)

type commandArgs struct {
	Target  string `json:"target"`
	Command string `json:"command"`
	Timeout string `json:"timeout"`
}

func parseCommandArgs(raw json.RawMessage, targets []string) (commandArgs, time.Duration, error) {
	var a commandArgs
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return a, 0, agentErr(CodeInvalidParams, "run_command takes target, command and timeout")
	}
	if !slices.Contains(targets, a.Target) {
		return a, 0, agentErr(CodeUnknownTarget, "run_command is not available on target %q; see list_targets", a.Target)
	}
	if strings.TrimSpace(a.Command) == "" || len(a.Command) > maxCommand || strings.ContainsRune(a.Command, 0) {
		return a, 0, agentErr(CodeInvalidParams, "command must be 1 to %d bytes, without NUL", maxCommand)
	}
	timeout := defaultCommandTimeout
	if a.Timeout != "" {
		d, err := time.ParseDuration(a.Timeout)
		if err != nil || d <= 0 || d > maxCommandTimeout {
			return a, 0, agentErr(CodeInvalidParams, "timeout must be a duration such as 30s, at most %s", maxCommandTimeout)
		}
		timeout = d
	}
	return a, timeout, nil
}

// runCommand runs an agent's command on one target that allows shells,
// recorded by the shell service, under the same slots as tools.
func (g *Gateway) runCommand(ctx context.Context, caller access.Principal, tok store.Token, cat *catalog, raw json.RawMessage, reqID string, start time.Time) *mcp.CallToolResult {
	name := builtin.RunCommand
	a, timeout, err := parseCommandArgs(raw, cat.shell)
	if err != nil {
		g.audit(caller, name, a.Target, reqID, start, err)
		var ae *AgentError
		errors.As(err, &ae)
		return errorResult(ae)
	}
	conn := cat.conns[a.Target]
	cctx, cancel := context.WithTimeout(ctx, timeout+callGrace)
	defer cancel()
	release, err := g.slots.acquire(cctx, conn.Name)
	if err != nil {
		g.audit(caller, name, conn.Name, reqID, start, fmt.Errorf("waiting for a slot: %w", err))
		return errorResult(agentErr(CodeTargetUnavailable, "the target is busy; try again"))
	}
	defer release()
	// The same check runs while the command does: it stops if the token
	// goes, loses shells or the target, or no longer allows the address.
	who, _, err := g.cfg.Access.Allow(caller, access.Action{Connection: conn.Name, Shell: true})
	if err != nil {
		g.audit(caller, name, conn.Name, reqID, start, err)
		return errorResult(agentErr(CodeUnknownTarget, "run_command is not available on this target"))
	}
	// Capture up to what may be kept; the result shows CommandOutput.
	keep := max(g.outputs.cfg.MaxSize, g.cfg.CommandOutput)
	res, err := g.cfg.Shells.RunCommand(cctx, who, conn, a.Command, timeout, keep)
	if err != nil {
		g.audit(caller, name, conn.Name, reqID, start, err)
		switch {
		case errors.Is(err, shell.ErrBusy):
			return errorResult(agentErr(CodeTargetUnavailable, "the target is busy; try again"))
		case errors.Is(err, shell.ErrRecording):
			return errorResult(agentErr(CodeToolFailed, "the command could not be recorded, so it did not run"))
		case errors.Is(err, shell.ErrNotAllowed):
			return errorResult(agentErr(CodeUnknownTarget, "run_command is not available on this target"))
		}
		return errorResult(transportError(err))
	}
	r := Result{Target: conn.Name, OK: true, ExitCode: res.Exit.Code, TimedOut: res.TimedOut}
	if res.Exit.Signal != "" && r.ExitCode == 0 {
		r.ExitCode = -1
	}
	if keep <= g.cfg.CommandOutput {
		keep = 0
	}
	g.shape(&r, tok, name, reqID, conn.Rewrite, string(res.Stdout), string(res.Stderr), res.Truncated, g.cfg.CommandOutput, keep, false)
	extra := []any{"exit_code", r.ExitCode, "timed_out", r.TimedOut, "recording", res.Recording, "reason", res.Reason}
	if r.Kept != nil {
		extra = append(extra, "kept_bytes", r.Kept.StdoutBytes+r.Kept.StderrBytes, "output", r.Kept.ID)
	}
	g.audit(caller, name, conn.Name, reqID, start, nil, extra...)
	out := textResult(envelope{Result: &r, UntrustedContent: true})
	out.Content = append(out.Content, resourceLinks(r)...)
	out.IsError = r.ExitCode != 0
	return out
}
