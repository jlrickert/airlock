package gateway

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/protocol"
	"github.com/jlrickert/airlock/internal/store"
)

const bigDef = `{"name": "big_dump", "type": "shell", "description": "A lot of output.", "max_output": "1KiB", "fanout": true,
 "params": {"type": "object", "additionalProperties": false, "properties": {}}}`

const reportDef = `{"name": "report", "type": "shell", "description": "A report.", "keep_output": "always",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}}`

const quietDef = `{"name": "quiet_dump", "type": "shell", "description": "Never kept.", "max_output": "1KiB", "keep_output": "never",
 "params": {"type": "object", "additionalProperties": false, "properties": {}}}`

// bigOutput is numbered lines that name web-1's real host, which the
// connection's rewrite turns into "web-1".
func bigOutput(n int) (raw, clean string) {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "line %06d on web-1.internal.example.com é\n", i)
	}
	raw = b.String()
	return raw, strings.ReplaceAll(raw, "web-1.internal.example.com", "web-1")
}

// readAll pages read_output to the end.
func readAll(t *testing.T, cs *mcp.ClientSession, id, stream string, length int) string {
	t.Helper()
	var sb strings.Builder
	for offset, pages := 0, 0; ; pages++ {
		if pages > 1000 {
			t.Fatal("read_output never ends")
		}
		res, body := call(t, cs, builtin.ReadOutput, map[string]any{"id": id, "stream": stream, "offset": offset, "length": length})
		if res.IsError || body["untrusted_content"] != true {
			t.Fatalf("read_output: %v", body)
		}
		sb.WriteString(body["text"].(string))
		next, _ := body["next_offset"].(float64)
		if next == 0 {
			return sb.String()
		}
		offset = int(next)
	}
}

func TestKeptOutput(t *testing.T) {
	e := setup(t)
	for _, d := range []string{bigDef, reportDef, quietDef} {
		def := mustDef(t, d)
		must(t, func() error {
			_, err := e.st.SaveScript(def, []byte("echo hi\n"), store.ScriptEdit{Mode: store.SaveCreate})
			return err
		})
	}
	raw, clean := bigOutput(5000) // ~245 KiB
	var asked atomic.Int64
	e.tr.RunFunc = func(_ context.Context, conn store.Connection, req protocol.Request) (protocol.Response, error) {
		asked.Store(req.KeepOutput)
		out := raw
		if conn.Name == "web-2" {
			out = strings.ReplaceAll(raw, "line", "LINE")
		}
		return protocol.Response{OK: true, Stdout: out, Stderr: "warn: web-1.internal.example.com\n"}, nil
	}
	secret := e.token(store.Token{Name: "agent", Connections: store.Scope{Tags: []string{"web"}}, Tools: store.Scope{All: true}})
	cs := e.connect(secret, nil)

	// Over max_output: the first KiB inline, and the rest kept.
	res, body := call(t, cs, "big_dump", map[string]any{"target": "web-1"})
	if asked.Load() != DefaultOutputMaxSize {
		t.Errorf("runner asked to keep %d", asked.Load())
	}
	full, _ := body["full_output"].(map[string]any)
	if full == nil || body["truncated"] != true || len(body["stdout"].(string)) > 1024 || !strings.HasPrefix(clean, body["stdout"].(string)) {
		t.Fatalf("result: %v", body)
	}
	id := full["id"].(string)
	if !outputIDRe.MatchString(id) || full["uri"] != outputURIPrefix+id || int(full["stdout_bytes"].(float64)) != len(clean) {
		t.Fatalf("full_output: %v", full)
	}
	var link *mcp.ResourceLink
	for _, c := range res.Content {
		if l, ok := c.(*mcp.ResourceLink); ok {
			link = l
		}
	}
	if link == nil || link.URI != outputURIPrefix+id || link.Size == nil || *link.Size != int64(len(clean)) {
		t.Fatalf("resource link: %+v", res.Content)
	}

	// read_output gives it all back, scrubbed, a page at a time; pages
	// never split a character.
	if got := readAll(t, cs, id, "stdout", 50_001); got != clean {
		t.Fatalf("read_output: %d bytes, want %d", len(got), len(clean))
	}
	if got := readAll(t, cs, id, "stderr", 7); got != "warn: web-1\n" {
		t.Fatalf("stderr: %q", got)
	}
	// So does the resource.
	rr, err := cs.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: link.URI})
	if err != nil || len(rr.Contents) != 2 || rr.Contents[0].Text != clean || rr.Contents[1].Text != "warn: web-1\n" {
		t.Fatalf("resource: %v", err)
	}
	if strings.Contains(e.gw.outputs.byID[id].stdout, "internal.example.com") {
		t.Fatal("kept output was not rewritten")
	}

	// Another token, even with the same scope, gets nothing.
	other := e.connect(e.token(store.Token{Name: "other", Connections: store.Scope{Tags: []string{"web"}}, Tools: store.Scope{All: true}}), nil)
	if res, body := call(t, other, builtin.ReadOutput, map[string]any{"id": id}); !res.IsError || errCode(body) != CodeNotFound {
		t.Fatalf("other token read_output: %v", body)
	}
	if _, err := other.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: link.URI}); err == nil {
		t.Fatal("other token read the resource")
	}
	for _, bad := range []map[string]any{{"id": "nope"}, {"id": id, "stream": "both"}, {"id": id, "length": 0}, {"id": id, "offset": -1}, {"id": id, "x": 1}} {
		if res, body := call(t, cs, builtin.ReadOutput, bad); !res.IsError || errCode(body) != CodeInvalidParams {
			t.Errorf("read_output %v: %v", bad, body)
		}
	}

	// Fan-out keeps each target's own output.
	res, body = call(t, cs, "big_dump", map[string]any{"targets": []string{"web-1", "web-2"}})
	results := body["results"].([]any)
	ids := map[string]bool{}
	for _, r := range results {
		f := r.(map[string]any)["full_output"].(map[string]any)
		ids[f["id"].(string)] = true
	}
	links := 0
	for _, c := range res.Content {
		if _, ok := c.(*mcp.ResourceLink); ok {
			links++
		}
	}
	if len(ids) != 2 || links != 2 || asked.Load() != DefaultOutputMaxSize/2 {
		t.Fatalf("fan-out: ids %v, links %d, asked %d", ids, links, asked.Load())
	}

	// always: a short preview inline, even when it would fit; never: cut
	// off as before.
	e.tr.RunFunc = func(context.Context, store.Connection, protocol.Request) (protocol.Response, error) {
		return protocol.Response{OK: true, Stdout: clean[:10000]}, nil
	}
	_, body = call(t, cs, "report", map[string]any{"target": "web-1"})
	if len(body["stdout"].(string)) != outputPreview || body["full_output"] == nil {
		t.Fatalf("always: %d bytes inline, full_output %v", len(body["stdout"].(string)), body["full_output"])
	}
	_, body = call(t, cs, "quiet_dump", map[string]any{"target": "web-1"})
	if body["full_output"] != nil || body["truncated"] != true || asked.Load() == 0 {
		t.Fatalf("never: %v", body)
	}

	// An hour later it is gone.
	e.gw.outputs.mu.Lock()
	e.gw.outputs.now = func() time.Time { return time.Now().Add(DefaultOutputTTL + time.Minute) }
	e.gw.outputs.mu.Unlock()
	if res, body := call(t, cs, builtin.ReadOutput, map[string]any{"id": id}); !res.IsError || errCode(body) != CodeNotFound {
		t.Fatalf("expired: %v", body)
	}

	// The owner's runs are kept for the owner alone.
	_, out, err := e.gw.RunAsOwner(context.Background(), ownerAPI, "big_dump", "web-1", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ownerID := strings.Split(strings.Split(string(out), `"id": "`)[1], `"`)[0]
	if _, ok := e.gw.ReadOutput(ownerID, "stdout", 0, 10); !ok {
		t.Fatal("owner cannot read their own output")
	}
	if res, _ := call(t, cs, builtin.ReadOutput, map[string]any{"id": ownerID}); !res.IsError {
		t.Fatal("an agent read the owner's output")
	}
}

func TestOutputsMemoryBound(t *testing.T) {
	o := newOutputs(OutputsConfig{MaxMemory: 100})
	a, _ := o.put(&keptOutput{token: "t", hash: "h", stdout: strings.Repeat("a", 60)})
	b, _ := o.put(&keptOutput{token: "t", hash: "h", stdout: strings.Repeat("b", 60)})
	if _, ok := o.get(a, "t", "h"); ok {
		t.Error("the oldest was not dropped")
	}
	if _, ok := o.get(b, "t", "h"); !ok || o.total != 60 {
		t.Errorf("newest gone, or total %d", o.total)
	}
	if _, ok := o.get(b, "t", "other"); ok {
		t.Error("a token with another hash read it")
	}
}

func TestReadPageRunes(t *testing.T) {
	k := &keptOutput{id: "x", stdout: "aéb"} // é is two bytes: 1 and 2
	p := readPage(k, "stdout", 0, 2)
	if p.Text != "a" || p.NextOffset != 1 {
		t.Fatalf("page 1: %+v", p)
	}
	p = readPage(k, "stdout", 2, 10) // inside é: starts at it
	if p.Text != "éb" || p.Offset != 1 || p.NextOffset != 0 {
		t.Fatalf("page from inside a rune: %+v", p)
	}
	if p := readPage(k, "stdout", 99, 10); p.Text != "" || p.TotalBytes != 4 {
		t.Fatalf("past the end: %+v", p)
	}
}
