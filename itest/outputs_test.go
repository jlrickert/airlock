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
// it, and another token cannot read it. It also pages find and grep with
// offset.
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

	// find and grep page with offset: no overlap, no gap.
	onTarget(t, "web-1", `mkdir -p /var/log/app/itest-pages && for i in $(seq 1 25); do printf 'page line %s\n' "$i" > /var/log/app/itest-pages/f$(printf %02d "$i").txt; done`)
	defer onTarget(t, "web-1", "rm -rf /var/log/app/itest-pages")
	lines := func(b map[string]any) []string {
		out, _ := b["stdout"].(string)
		return strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	}
	for _, tool := range []string{"find", "grep"} {
		args := func() map[string]any {
			ar := map[string]any{"target": "web-1", "root": "logs", "path": "itest-pages", "pattern": "^page line"}
			if tool == "find" {
				ar = map[string]any{"target": "web-1", "root": "logs", "path": "itest-pages", "name": "*.txt", "type": "file"}
			}
			return ar
		}
		_, b := a.call(tool, args())
		want := lines(b)
		var got []string
		for off, pages := 0, 0; ; pages++ {
			if pages > 10 {
				t.Fatalf("%s paging does not end", tool)
			}
			ar := args()
			ar["limit"], ar["offset"] = 7, off
			res, b := a.call(tool, ar)
			if res.IsError {
				t.Fatalf("%s offset %d: %v", tool, off, withoutOutput(b))
			}
			got = append(got, lines(b)...)
			next, ok := b["next_offset"].(float64)
			if !ok {
				break
			}
			if int(next) != off+7 {
				t.Errorf("%s next_offset %v after offset %d", tool, next, off)
			}
			off = int(next)
		}
		if len(want) != 25 || !slices.Equal(got, want) {
			t.Errorf("%s pages %v, whole %v", tool, got, want)
		}
	}
}
