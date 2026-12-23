package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/output"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
	"github.com/jlrickert/airlock/internal/vault"
)

// Agent-facing error codes. Messages are fixed text or describe only the
// agent's own input; the real cause goes to the audit log.
const (
	CodeInvalidParams     = "invalid_params"
	CodeUnknownTarget     = "unknown_target"
	CodeTargetUnavailable = "target_unavailable"
	CodeToolFailed        = "tool_failed"
	CodeNotFound          = "not_found"
	CodeRateLimited       = "rate_limited"
	CodeUnauthorized      = "unauthorized"
	CodeOutputMismatch    = "output_mismatch"
	CodeRefused           = "refused"
	CodeInternal          = "internal"
)

// AgentError is an error shown to an agent.
type AgentError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *AgentError) Error() string { return e.Code + ": " + e.Message }

func agentErr(code, format string, args ...any) *AgentError {
	return &AgentError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Result is what one target returned.
type Result struct {
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	ExitCode  int    `json:"exit_code"`
	Stdout    string `json:"stdout"`
	Stderr    string `json:"stderr,omitempty"`
	Data      any    `json:"data,omitempty"`
	TimedOut  bool   `json:"timed_out,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	// NextOffset is the offset of the next page of a built-in's results.
	NextOffset int  `json:"next_offset,omitempty"`
	DryRun     bool `json:"dry_run,omitempty"`
	// Kept is set when the whole output was kept to read later.
	Kept  *Kept       `json:"full_output,omitempty"`
	Error *AgentError `json:"error,omitempty"`
}

var errNoOutput = errors.New("no such kept output for this token")

// ownerName is the name of RunAsOwner's stand-in token.
const ownerName = audit.Owner

// envelope wraps results so agents can tell data from instructions.
type envelope struct {
	*Result
	Results          []Result `json:"results,omitempty"`
	UntrustedContent bool     `json:"untrusted_content"`
}

// maxResultTotal bounds the output of one call across all targets.
const maxResultTotal = 8 << 20

// callGrace is added to a tool's timeout for transport and placement.
const callGrace = 30 * time.Second

func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// args is a tool call's arguments split into routing and parameters.
type args struct {
	target  string
	targets []string
	tags    []string
	dryRun  bool
	params  map[string]json.RawMessage
}

func parseArgs(raw json.RawMessage) (args, error) {
	var a args
	a.params = map[string]json.RawMessage{}
	if len(bytes.TrimSpace(raw)) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if err := json.Unmarshal(raw, &a.params); err != nil {
			return a, agentErr(CodeInvalidParams, "arguments must be a JSON object")
		}
	}
	take := func(name string, v any) error {
		r, ok := a.params[name]
		if !ok {
			return nil
		}
		delete(a.params, name)
		if err := json.Unmarshal(r, v); err != nil {
			return agentErr(CodeInvalidParams, "%s has the wrong type", name)
		}
		return nil
	}
	for name, v := range map[string]any{"target": &a.target, "targets": &a.targets, "tags": &a.tags, "dry_run": &a.dryRun} {
		if err := take(name, v); err != nil {
			return a, err
		}
	}
	return a, nil
}

// resolve picks the targets of a call.
func resolve(c *catalog, e *entry, a args) ([]string, error) {
	n := 0
	for _, set := range []bool{a.target != "", a.targets != nil, a.tags != nil} {
		if set {
			n++
		}
	}
	if n == 0 {
		return nil, agentErr(CodeInvalidParams, "give a target (call list_targets to see them)")
	}
	if n > 1 {
		return nil, agentErr(CodeInvalidParams, "give exactly one of target, targets or tags")
	}
	if !e.def.Fanout && a.target == "" {
		return nil, agentErr(CodeInvalidParams, "this tool runs on one target at a time; use target")
	}
	switch {
	case a.target != "":
		if !slices.Contains(e.targets, a.target) {
			return nil, agentErr(CodeUnknownTarget, "unknown target %q for this tool", a.target)
		}
		return []string{a.target}, nil
	case a.targets != nil:
		if len(a.targets) == 0 {
			return nil, agentErr(CodeInvalidParams, "targets is empty")
		}
		var out []string
		for _, t := range a.targets {
			if !slices.Contains(e.targets, t) {
				return nil, agentErr(CodeUnknownTarget, "unknown target %q for this tool", t)
			}
			if !slices.Contains(out, t) {
				out = append(out, t)
			}
		}
		return out, nil
	default:
		if len(a.tags) == 0 {
			return nil, agentErr(CodeInvalidParams, "tags is empty")
		}
		var out []string
		for _, t := range e.targets {
			conn := c.conns[t]
			if conn.HasAnyTag(a.tags) {
				out = append(out, t)
			}
		}
		if len(out) == 0 {
			return nil, agentErr(CodeUnknownTarget, "no target of this tool has any of those tags")
		}
		return out, nil
	}
}

// callTool runs a tool for a token. It returns a protocol-level error only
// for problems with the call itself; failures on a target are results.
func (g *Gateway) callTool(ctx context.Context, ts *tokenServer, name string, raw json.RawMessage) *mcp.CallToolResult {
	who := agentOf(ctx, ts.token.Name)
	tok, err := g.currentToken(ts)
	if err != nil {
		g.audit(who, name, "", newRequestID(), time.Now(), err)
		return errorResult(agentErr(CodeUnauthorized, "this token is no longer valid"))
	}
	if !g.limiter.allow(ts.hash, tok.RatePerMinute) {
		g.audit(who, name, "", newRequestID(), time.Now(), errors.New("rate limited"))
		return errorResult(agentErr(CodeRateLimited, "too many calls; slow down"))
	}
	return g.invoke(ctx, who, tok, name, raw)
}

// RunAsOwner runs a tool on one connection for the owner (airlock tool
// run), through the same validation and output handling as an agent call.
// who is the owner as the audit log should name them. The result is the
// JSON an agent would see.
func (g *Gateway) RunAsOwner(ctx context.Context, who audit.Actor, tool, connection string, params map[string]json.RawMessage, dryRun bool) (isError bool, result json.RawMessage, err error) {
	args := map[string]any{"target": connection}
	for k, v := range params {
		if _, reserved := spec.ReservedParams[k]; reserved {
			return false, nil, fmt.Errorf("parameter %q is reserved", k)
		}
		args[k] = v
	}
	if dryRun {
		args["dry_run"] = true
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return false, nil, err
	}
	tok := store.Token{Name: ownerName, Kind: store.TokenAgent, Tools: store.Scope{All: true}, Connections: store.Scope{Names: []string{connection}}}
	res := g.invoke(ctx, access.Principal{Actor: who}, tok, tool, raw)
	return res.IsError, json.RawMessage(res.Content[0].(*mcp.TextContent).Text), nil
}

// invoke runs a call for a token whose validity is already established.
// who is the caller as the audit log names them.
func (g *Gateway) invoke(ctx context.Context, who access.Principal, tok store.Token, name string, raw json.RawMessage) *mcp.CallToolResult {
	reqID := newRequestID()
	start := time.Now()
	cat, err := buildCatalog(g.cfg.Store, tok)
	if err != nil {
		g.audit(who, name, "", reqID, start, err)
		return errorResult(agentErr(CodeInternal, "internal error"))
	}
	if name == builtin.ListTargets {
		res, n, err := g.listTargets(cat, raw)
		g.audit(who, name, "", reqID, start, err, "targets", n)
		return res
	}
	if name == builtin.ReadOutput {
		return g.readOutput(who, tok, raw, reqID, start)
	}
	if name == builtin.RunCommand && g.cfg.Shells != nil {
		return g.runCommand(ctx, who, tok, cat, raw, reqID, start)
	}
	if t := databaseTools[name]; t != nil && g.cfg.Databases != nil && cat.databases.offers(name) {
		return g.databaseCall(ctx, who, cat, name, t, raw, reqID, start)
	}
	e := cat.tools[name]
	if e == nil {
		g.audit(who, name, "", reqID, start, errors.New("tool not in catalog"))
		return errorResult(agentErr(CodeInvalidParams, "unknown tool %q", name))
	}
	a, err := parseArgs(raw)
	if err == nil && a.dryRun && e.def.DryRun == nil {
		err = agentErr(CodeInvalidParams, "this tool has no dry run")
	}
	var targets []string
	if err == nil {
		targets, err = resolve(cat, e, a)
	}
	if err == nil {
		if _, verr := e.def.Params.Validate(a.params); verr != nil {
			err = agentErr(CodeInvalidParams, "%s", verr.Error())
		}
	}
	if err != nil {
		g.audit(who, name, "", reqID, start, err)
		var ae *AgentError
		if errors.As(err, &ae) {
			return errorResult(ae)
		}
		return errorResult(agentErr(CodeInternal, "internal error"))
	}

	perTarget := min(int(e.def.MaxOutput), maxResultTotal/len(targets))
	keep := 0
	if !e.builtin && e.def.KeepOutput != spec.KeepNever {
		keep = g.outputs.cfg.MaxSize
	}
	results := make([]Result, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() {
			results[i] = g.runOne(ctx, who, tok, e, cat.conns[t], a, reqID, perTarget, keep/len(targets))
		})
	}
	wg.Wait()

	if len(targets) == 1 && a.target != "" {
		r := results[0]
		res := textResult(envelope{Result: &r, UntrustedContent: true})
		res.Content = append(res.Content, resourceLinks(r)...)
		res.IsError = !r.OK || r.ExitCode != 0
		if r.Data != nil {
			res.StructuredContent = r.Data
		}
		return res
	}
	allFailed := true
	for _, r := range results {
		if r.OK && r.ExitCode == 0 {
			allFailed = false
		}
	}
	res := textResult(envelope{Results: results, UntrustedContent: true})
	res.Content = append(res.Content, resourceLinks(results...)...)
	res.IsError = allFailed
	return res
}

// runOne runs the tool on one connection and prepares its result. maxOut
// bounds the inline output; keep, when above it, is how much may be kept
// to read later.
func (g *Gateway) runOne(ctx context.Context, who access.Principal, tok store.Token, e *entry, conn store.Connection, a args, reqID string, maxOut, keep int) Result {
	start := time.Now()
	r := Result{Target: conn.Name, DryRun: a.dryRun}
	var req protocol.Request
	var err error
	if e.builtin {
		req = protocol.Request{Op: protocol.OpBuiltin, Builtin: e.name, Roots: conn.Roots, Params: a.params}
	} else if req, err = transport.ScriptRequest(conn, e.raw, e.body, a.params); err != nil {
		g.audit(who, e.name, conn.Name, reqID, start, err)
		r.Error = agentErr(CodeToolFailed, "the tool is not set up for this target")
		return r
	}
	if keep <= maxOut {
		keep = 0
	}
	req.RequestID, req.DryRun, req.KeepOutput = reqID, a.dryRun, int64(keep)

	cctx, cancel := context.WithTimeout(ctx, time.Duration(e.def.Timeout)+callGrace)
	defer cancel()
	release, err := g.slots.acquire(cctx, conn.Name)
	if err != nil {
		g.audit(who, e.name, conn.Name, reqID, start, fmt.Errorf("waiting for a slot: %w", err))
		r.Error = agentErr(CodeTargetUnavailable, "the target is busy; try again")
		return r
	}
	resp, err := g.cfg.Transport.Run(cctx, conn, req)
	release()
	if err != nil {
		g.audit(who, e.name, conn.Name, reqID, start, err)
		r.Error = transportError(err)
		return r
	}
	if resp.Error != nil {
		g.audit(who, e.name, conn.Name, reqID, start, fmt.Errorf("runner: %s: %s", resp.Error.Code, resp.Error.Message))
		r.Error = runnerError(resp.Error, conn)
		return r
	}

	r.OK = true
	r.ExitCode, r.TimedOut = resp.ExitCode, resp.TimedOut
	whole, complete := g.shape(&r, tok, e.name, reqID, conn.Rewrite, resp.Stdout, resp.Stderr, resp.Truncated,
		maxOut, keep, e.def.KeepOutput == spec.KeepAlways)
	if resp.NextOffset > 0 && len(r.Stdout) == len(whole) { // a page the gateway did not cut
		r.NextOffset = resp.NextOffset
	}
	if o := e.def.Output; o != nil && len(o.Schema) > 0 && r.ExitCode == 0 && complete {
		var data any
		if err := json.Unmarshal([]byte(whole), &data); err != nil {
			r.OK = false
			r.Error = agentErr(CodeOutputMismatch, "the tool's output was not the JSON it promises")
		} else {
			r.Data = data
		}
	}
	extra := []any{"exit_code", r.ExitCode, "timed_out", r.TimedOut, "dry_run", a.dryRun}
	if r.Kept != nil {
		extra = append(extra, "kept_bytes", r.Kept.StdoutBytes+r.Kept.StderrBytes, "output", r.Kept.ID)
	}
	g.audit(who, e.name, conn.Name, reqID, start, nil, extra...)
	return r
}

// shape cleans a run's output (rewrites and redaction) and cuts the
// inline copy to inline bytes (a short preview when always). When keep is
// set and the copy was cut, or always, the whole cleaned output is kept
// for the token to read later. It returns the cleaned stdout and whether
// it is complete within inline, for parsing structured output.
func (g *Gateway) shape(r *Result, tok store.Token, tool, reqID string, rules []store.Rewrite, stdout, stderr string,
	runnerCut bool, inline, keep int, always bool) (string, bool) {
	whole := max(inline, keep)
	so, cutOut := output.Clean(stdout, rules, whole)
	se, cutErr := output.Clean(stderr, rules, whole)
	shown := inline
	if always && keep > 0 {
		shown = min(inline, outputPreview)
	}
	var c1, c2 bool
	r.Stdout, c1 = output.Truncate(so, shown)
	r.Stderr, c2 = output.Truncate(se, 64<<10)
	r.Truncated = runnerCut || cutOut || cutErr || c1 || c2
	if keep > 0 && (c1 || c2 || always) {
		id, exp := g.outputs.put(&keptOutput{token: tok.Name, hash: tokenHash(tok), tool: tool, target: r.Target,
			req: reqID, stdout: so, stderr: se})
		r.Kept = &Kept{ID: id, URI: outputURIPrefix + id, StdoutBytes: len(so), StderrBytes: len(se), Expires: exp,
			Truncated: runnerCut || cutOut || cutErr}
	}
	return so, !runnerCut && !cutOut && len(so) <= inline
}

func transportError(err error) *AgentError {
	switch {
	case errors.Is(err, transport.ErrUnreachable), errors.Is(err, transport.ErrAuth),
		errors.Is(err, transport.ErrHostKey), errors.Is(err, transport.ErrBreaker),
		errors.Is(err, vault.ErrSealed), errors.Is(err, context.DeadlineExceeded):
		return agentErr(CodeTargetUnavailable, "the target is not available right now")
	default:
		return agentErr(CodeToolFailed, "the tool could not run on this target")
	}
}

// runnerError passes on runner refusals that are about the agent's input,
// scrubbed of connection details; everything else gets a fixed message.
func runnerError(e *protocol.Error, conn store.Connection) *AgentError {
	switch e.Code {
	case protocol.CodeInvalidParams, protocol.CodeDryRunUnsupported:
		return agentErr(CodeInvalidParams, "%s", scrub(e.Message, conn))
	case protocol.CodeUnknownRoot:
		return agentErr(CodeInvalidParams, "unknown root")
	case protocol.CodeNotFound:
		return agentErr(CodeNotFound, "%s", scrub(e.Message, conn))
	default:
		return agentErr(CodeToolFailed, "the tool could not run on this target")
	}
}

// listTargets answers list_targets, with how many targets it listed.
func (g *Gateway) listTargets(c *catalog, raw json.RawMessage) (*mcp.CallToolResult, int, error) {
	var in struct {
		Tags []string `json:"tags"`
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			ae := agentErr(CodeInvalidParams, "list_targets takes only tags")
			return errorResult(ae), 0, ae
		}
	}
	ts := c.targets(in.Tags)
	if ts == nil {
		ts = []Target{}
	}
	res := textResult(map[string]any{"targets": ts})
	res.StructuredContent = map[string]any{"targets": ts}
	return res, len(ts), nil
}

func textResult(v any) *mcp.CallToolResult {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		b = []byte(`{"error":{"code":"internal","message":"internal error"}}`)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(b)}}}
}

func errorResult(e *AgentError) *mcp.CallToolResult {
	res := textResult(map[string]any{"error": e})
	res.IsError = true
	return res
}

// audit records one tool call: by whom, on which target, and err when it
// was refused or failed before the tool ran.
func (g *Gateway) audit(who access.Principal, tool, target, reqID string, start time.Time, err error, extra ...any) {
	g.cfg.Audit.Record(audit.Event{Type: audit.ToolCall, Actor: who.Actor, Target: target, Tool: tool, Err: err,
		Attrs: append([]any{"request_id", reqID, "duration_ms", time.Since(start).Milliseconds()}, extra...)})
}

// agentKey carries the caller of /mcp to the tool handlers.
type agentKey struct{}

// agentOf is the agent behind a call.
func agentOf(ctx context.Context, token string) access.Principal {
	if who, ok := ctx.Value(agentKey{}).(access.Principal); ok {
		return who
	}
	return access.Principal{Actor: audit.Actor{Name: token, Kind: access.KindAgent, Via: audit.ViaMCP}}
}
