//go:build integration

package itest

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// testFullOutput covers what an agent does with output too big for a
// result: the first part comes back inline with full_output and a resource
// link, read_output pages the rest byte for byte, the resource returns all of
// it, and another token cannot read it.
func testFullOutput(t *testing.T) {
	a := connectAgent(t)
	if !slices.Contains(a.tools(), "read_output") {
		t.Fatal("tools/list lacks read_output")
	}

	res, body := a.call("big_report", map[string]any{"target": "web-1"})
	if res.IsError {
		t.Fatalf("big_report: %v", withoutOutput(body))
	}
	fo, _ := body["full_output"].(map[string]any)
	if fo == nil || body["truncated"] != true {
		t.Fatalf("no full_output on a cut-off result: %v", withoutOutput(body))
	}
	id, _ := fo["id"].(string)
	total := int(fo["stdout_bytes"].(float64))
	inline, _ := body["stdout"].(string)
	if total <= len(inline) || len(inline) > 1<<20 {
		t.Errorf("inline %d bytes, full %d", len(inline), total)
	}
	var link *mcp.ResourceLink
	for _, c := range res.Content {
		if l, ok := c.(*mcp.ResourceLink); ok {
			link = l
		}
	}
	if link == nil || link.URI != "airlock://output/"+id {
		t.Fatalf("resource link %+v for %s", link, id)
	}

	// read_output, page by page, gives exactly what the server printed.
	var all strings.Builder
	for off, pages := 0, 0; ; pages++ {
		if pages > 10 {
			t.Fatal("read_output does not end")
		}
		_, p := a.call("read_output", map[string]any{"id": id, "offset": off, "length": 1 << 20})
		if errCode(p) != "" || int(p["offset"].(float64)) != off {
			t.Fatalf("read_output at %d: %v", off, withoutOutput(p))
		}
		all.WriteString(p["text"].(string))
		next, ok := p["next_offset"].(float64)
		if !ok {
			break
		}
		off = int(next)
	}
	want := strings.Fields(onTarget(t, "web-1", "seq -f 'report row %07g of the day' 1 120000 | sha256sum"))[0]
	sum := sha256.Sum256([]byte(all.String()))
	if got := hex.EncodeToString(sum[:]); got != want || all.Len() != total || !strings.HasPrefix(all.String(), inline) {
		t.Errorf("read_output gave %d bytes (sha256 %s), want %d (%s)", all.Len(), got, total, want)
	}

	rr, err := a.cs.ReadResource(ctx(t), &mcp.ReadResourceParams{URI: link.URI})
	if err != nil || len(rr.Contents) == 0 || rr.Contents[0].Text != all.String() {
		t.Errorf("resource read: %v", err)
	}

	// Another token sees nothing, the same as for an id that never existed.
	secret, err := os.ReadFile(filepath.Join(stateDir, "db-agent.token"))
	if err != nil {
		t.Fatal(err)
	}
	other := connectAs(t, string(secret))
	for _, bad := range []string{id, "out_" + strings.Repeat("0", 32)} {
		if _, p := other.call("read_output", map[string]any{"id": bad}); errCode(p) != "not_found" {
			t.Errorf("another token reading %s: %v", bad, withoutOutput(p))
		}
		if _, err := other.cs.ReadResource(ctx(t), &mcp.ReadResourceParams{URI: "airlock://output/" + bad}); err == nil {
			t.Errorf("another token read the resource %s", bad)
		}
	}

}
