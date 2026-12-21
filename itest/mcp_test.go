//go:build integration

package itest

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type bearer string

func (b bearer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// agent is an MCP session with the seeded dev-agent token. It keeps every
// result so the leak check can look at them afterwards.
type agent struct {
	t       *testing.T
	cs      *mcp.ClientSession
	changed chan struct{}
}

var (
	seenMu sync.Mutex
	seen   []string // agent-visible text from every call, stdout removed
)

func connectAgent(t *testing.T) *agent {
	t.Helper()
	secret, err := os.ReadFile(filepath.Join(stateDir, "agent.token"))
	if err != nil {
		t.Fatal(err)
	}
	return connectAs(t, string(secret))
}

// connectAs opens an MCP session with the given agent token.
func connectAs(t *testing.T, secret string) *agent {
	t.Helper()
	var err error
	a := &agent{t: t, changed: make(chan struct{}, 16)}
	c := mcp.NewClient(&mcp.Implementation{Name: "itest", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			select {
			case a.changed <- struct{}{}:
			default:
			}
		},
	})
	a.cs, err = c.Connect(ctx(t), &mcp.StreamableClientTransport{
		Endpoint:   baseURL + "/mcp",
		HTTPClient: &http.Client{Transport: bearer(strings.TrimSpace(secret))},
		MaxRetries: -1,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.cs.Close() })
	if ir := a.cs.InitializeResult(); ir != nil {
		remember(ir.Instructions)
	}
	return a
}

func (a *agent) tools() []string {
	a.t.Helper()
	res, err := a.cs.ListTools(ctx(a.t), nil)
	if err != nil {
		a.t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
		b, _ := json.Marshal(tl)
		remember(string(b))
	}
	slices.Sort(names)
	return names
}

// call runs a tool and returns the result and its JSON body.
func (a *agent) call(name string, args map[string]any) (*mcp.CallToolResult, map[string]any) {
	a.t.Helper()
	res, err := a.cs.CallTool(ctx(a.t), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		a.t.Fatalf("%s: %v", name, err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	remember(withoutOutput(mustJSON(a.t, text)))
	return res, mustJSON(a.t, text)
}

// withoutOutput drops (in place) what the target printed, which is the target's own
// data, and keeps everything airlock wrote.
func withoutOutput(body map[string]any) string {
	strip := func(m map[string]any) {
		delete(m, "stdout")
		delete(m, "stderr")
		delete(m, "data")
		delete(m, "text") // read_output
	}
	strip(body)
	if rs, ok := body["results"].([]any); ok {
		for _, r := range rs {
			if m, ok := r.(map[string]any); ok {
				strip(m)
			}
		}
	}
	b, _ := json.Marshal(body)
	return string(b)
}

func remember(s string) {
	seenMu.Lock()
	seen = append(seen, s)
	seenMu.Unlock()
}

func errCode(body map[string]any) string {
	if e, ok := body["error"].(map[string]any); ok {
		c, _ := e["code"].(string)
		return c
	}
	return ""
}
