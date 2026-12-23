package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/builtin"
)

// With an agent token the CLI is a client of the gateway's /mcp endpoint:
// it sends what an MCP client such as Claude Code sends, so the token's
// scope, the parameter checks, the output handling and the audit log are
// the gateway's own, and the CLI offers exactly what MCP does.

// routingParams are the arguments of a tool call that pick where it runs.
// On the command line they are --target, --tag and --dry-run.
var routingParams = []string{"target", "targets", "tags", "dry_run"}

type bearerTransport struct {
	token string
	next  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.next.RoundTrip(r)
}

// agentSession opens an MCP session with a saved token. Close it when
// done: the gateway keeps a session until it is closed or goes idle.
func (a *App) agentSession(ctx context.Context, p SavedToken) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "airlock-cli", Version: a.Version}, nil)
	cs, err := c.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:   strings.TrimRight(p.Server, "/") + "/mcp",
		HTTPClient: &http.Client{Transport: bearerTransport{token: p.Token, next: http.DefaultTransport}},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		return nil, fmt.Errorf("cannot open a session with %s (is the token still valid from this address?): %w", p.Server, err)
	}
	return cs, nil
}

// agentTools lists the token's tools as the gateway offers them.
func agentTools(ctx context.Context, cs *mcp.ClientSession) ([]*mcp.Tool, error) {
	var out []*mcp.Tool
	for t, err := range cs.Tools(ctx, nil) {
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// cliOwnCommand reports a gateway tool the CLI offers as its own command
// rather than in tool list: list_targets (target list) and read_output
// (tool output).
func cliOwnCommand(name string) bool {
	return name == builtin.ListTargets || name == builtin.ReadOutput
}

func findTool(tools []*mcp.Tool, name string) *mcp.Tool {
	for _, t := range tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// errNoTool is what an agent token gets for a tool outside its scope.
func errNoTool(name string) error {
	return &ExitErr{Code: ExitNotFound, Err: fmt.Errorf("no tool %q for this token (see: airlock tool list)", name)}
}

// agentCall calls one tool and returns the gateway's JSON result.
func agentCall(ctx context.Context, cs *mcp.ClientSession, name string, args map[string]any) (isError bool, result json.RawMessage, err error) {
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return false, nil, err
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			return res.IsError, json.RawMessage(t.Text), nil
		}
	}
	return res.IsError, nil, errors.New("the gateway sent a result with no text")
}

// toolSchema is the part of a tool's input schema the CLI reads.
type toolSchema struct {
	Properties map[string]toolParam `json:"properties"`
	Required   []string             `json:"required"`
}

type toolParam struct {
	Type        string          `json:"type"`
	Description string          `json:"description"`
	Enum        []any           `json:"enum"`
	Default     json.RawMessage `json:"default"`
	Items       *toolParam      `json:"items"`
}

func schemaOf(t *mcp.Tool) toolSchema {
	var s toolSchema
	if b, err := json.Marshal(t.InputSchema); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

// params are the tool's own parameters, without the routing ones.
func (s toolSchema) params() []string {
	var names []string
	for n := range s.Properties {
		if !slices.Contains(routingParams, n) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return names
}

// targets are the targets the tool may run on for this token.
func (s toolSchema) targets() []string {
	var out []string
	for _, v := range s.Properties["target"].Enum {
		if str, ok := v.(string); ok {
			out = append(out, str)
		}
	}
	return out
}

// takesTarget is false for a tool that runs on no target, such as db_list.
func (s toolSchema) takesTarget() bool { _, ok := s.Properties["target"]; return ok }

func (s toolSchema) fanout() bool { _, ok := s.Properties["targets"]; return ok }
func (s toolSchema) dryRun() bool { _, ok := s.Properties["dry_run"]; return ok }

// optionName is how a parameter is written as an option: --lines, and
// --dry-run style dashes are accepted for underscores.
func optionKey(opt string) string { return strings.ReplaceAll(opt, "-", "_") }

// typed reads one option value as the schema's type says.
func typed(name string, p toolParam, v string) (any, error) {
	switch p.Type {
	case "integer":
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, usagef("--%s takes a whole number, not %q", name, v)
		}
		return n, nil
	case "number":
		n, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return nil, usagef("--%s takes a number, not %q", name, v)
		}
		return n, nil
	case "boolean":
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, usagef("--%s takes true or false, not %q", name, v)
		}
		return b, nil
	case "object":
		var o any
		if err := json.Unmarshal([]byte(v), &o); err != nil {
			return nil, usagef("--%s takes a JSON object", name)
		}
		return o, nil
	default:
		return v, nil
	}
}

// toolOptions reads the options after "--" as the tool's parameters:
// --lines 5, --lines=5, --follow (a boolean), and a repeated option for an
// array. With a schema, values take its types and unknown options are
// refused. Without one (the owner's path) a value is JSON when it parses
// and a string otherwise, as with --param.
func toolOptions(rest []string, schema *toolSchema) (map[string]any, error) {
	out := map[string]any{}
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		if !strings.HasPrefix(arg, "--") || len(arg) == 2 {
			return nil, usagef("after --, parameters are options: --NAME VALUE (got %q)", arg)
		}
		name, val, hasVal := strings.Cut(arg[2:], "=")
		name = optionKey(name)
		if slices.Contains(routingParams, name) {
			return nil, usagef("--%s goes before the --: use --target, --tag or --dry-run", name)
		}
		next := func() (string, bool) {
			if hasVal {
				return val, true
			}
			if i+1 < len(rest) && !strings.HasPrefix(rest[i+1], "--") {
				i++
				return rest[i], true
			}
			return "", false
		}
		if schema == nil {
			v, ok := next()
			var decoded any = true
			if ok {
				_ = json.Unmarshal(paramValue(v), &decoded)
			}
			if prev, dup := out[name]; dup {
				if list, isList := prev.([]any); isList {
					decoded = append(list, decoded)
				} else {
					decoded = []any{prev, decoded}
				}
			}
			out[name] = decoded
			continue
		}
		p, known := schema.Properties[name]
		if !known {
			valid := schema.params()
			for j := range valid {
				valid[j] = "--" + valid[j]
			}
			if len(valid) == 0 {
				return nil, usagef("this tool takes no parameters (got --%s)", name)
			}
			return nil, usagef("this tool has no parameter --%s; it takes %s", name, strings.Join(valid, ", "))
		}
		switch p.Type {
		case "boolean":
			v := any(true)
			if hasVal {
				var err error
				if v, err = typed(name, p, val); err != nil {
					return nil, err
				}
			}
			out[name] = v
		case "array":
			v, ok := next()
			if !ok {
				return nil, usagef("--%s needs a value", name)
			}
			item := toolParam{Type: "string"}
			if p.Items != nil {
				item = *p.Items
			}
			tv, err := typed(name, item, v)
			if err != nil {
				return nil, err
			}
			list, _ := out[name].([]any)
			out[name] = append(list, tv)
		default:
			v, ok := next()
			if !ok {
				return nil, usagef("--%s needs a value", name)
			}
			tv, err := typed(name, p, v)
			if err != nil {
				return nil, err
			}
			out[name] = tv
		}
	}
	return out, nil
}

// briefly is the first line of a description, cut to fit a table.
func briefly(s string, limit int) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit-1]) + "…"
	}
	return s
}

// agentTargets calls list_targets.
func agentTargets(ctx context.Context, cs *mcp.ClientSession, tags []string) (json.RawMessage, error) {
	args := map[string]any{}
	if len(tags) > 0 {
		args["tags"] = tags
	}
	isErr, raw, err := agentCall(ctx, cs, builtin.ListTargets, args)
	if err != nil {
		return nil, err
	}
	if isErr {
		return nil, fmt.Errorf("list_targets: %s", raw)
	}
	return raw, nil
}
