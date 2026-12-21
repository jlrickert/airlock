//go:build linux

package runner

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/protocol"
)

func builtinReq(t *testing.T, roots map[string]string, name, params string) protocol.Response {
	t.Helper()
	var p map[string]json.RawMessage
	if err := json.Unmarshal([]byte(params), &p); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(protocol.Request{V: 1, Op: protocol.OpBuiltin, Builtin: name, Params: p, Roots: roots})
	return serve(t, string(b), Config{})
}

func fixture(t *testing.T) (root, outside string) {
	t.Helper()
	base := t.TempDir()
	root = filepath.Join(base, "app")
	outside = filepath.Join(base, "secret")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "logs", "old"), 0o755))
	must(os.MkdirAll(outside, 0o700))
	must(os.WriteFile(filepath.Join(outside, "key"), []byte("TOPSECRET\n"), 0o600))
	var b strings.Builder
	for i := 1; i <= 300; i++ {
		fmt.Fprintf(&b, "line %d level=%s\n", i, map[bool]string{true: "ERROR", false: "info"}[i%50 == 0])
	}
	must(os.WriteFile(filepath.Join(root, "logs", "app.log"), []byte(b.String()), 0o644))
	must(os.WriteFile(filepath.Join(root, "logs", "old", "a.log"), []byte("ERROR old\n"), 0o644))
	must(os.WriteFile(filepath.Join(root, "bin.dat"), []byte("ERROR\x00binary"), 0o644))
	must(os.Symlink(filepath.Join(outside, "key"), filepath.Join(root, "abs-link")))
	must(os.Symlink("../secret/key", filepath.Join(root, "rel-escape")))
	must(os.Symlink("logs/app.log", filepath.Join(root, "inside-link")))
	return root, outside
}

func TestBuiltinsStayInsideRoots(t *testing.T) {
	root, _ := fixture(t)
	roots := map[string]string{"app": root}
	escapes := []struct{ tool, params string }{
		{"read_file", `{"root":"app","path":"../secret/key"}`},
		{"read_file", `{"root":"app","path":"/etc/passwd"}`},
		{"read_file", `{"root":"app","path":"abs-link"}`},
		{"read_file", `{"root":"app","path":"rel-escape"}`},
		{"tail_file", `{"root":"app","path":"logs/../../secret/key"}`},
		{"checksum", `{"root":"app","path":"rel-escape"}`},
		{"list_dir", `{"root":"app","path":"../secret"}`},
		{"grep", `{"root":"app","path":"..","pattern":"TOPSECRET"}`},
		{"list_dir", `{"root":"other"}`},
	}
	for _, e := range escapes {
		r := builtinReq(t, roots, e.tool, e.params)
		if r.OK && strings.Contains(r.Stdout, "TOPSECRET") {
			t.Fatalf("%s %s escaped the root: %q", e.tool, e.params, r.Stdout)
		}
		if r.OK && e.tool == "list_dir" {
			t.Fatalf("%s %s should be refused: %q", e.tool, e.params, r.Stdout)
		}
		if r.OK && (e.tool == "read_file" || e.tool == "tail_file" || e.tool == "checksum") {
			t.Fatalf("%s %s should be refused: %+v", e.tool, e.params, r)
		}
	}
	// Grepping the whole root never reads the outside secret through links.
	r := builtinReq(t, roots, "grep", `{"root":"app","pattern":"TOPSECRET"}`)
	if strings.Contains(r.Stdout, "TOPSECRET") {
		t.Fatalf("grep followed a link out: %q", r.Stdout)
	}
}

func TestBuiltinTools(t *testing.T) {
	root, _ := fixture(t)
	roots := map[string]string{"app": root}

	r := builtinReq(t, roots, "list_dir", `{"root":"app"}`)
	var ld struct {
		Entries []entry `json:"entries"`
	}
	if !r.OK || json.Unmarshal([]byte(r.Stdout), &ld) != nil || len(ld.Entries) != 5 {
		t.Fatalf("list_dir: %+v", r)
	}

	r = builtinReq(t, roots, "tail_file", `{"root":"app","path":"logs/app.log","lines":2}`)
	if r.Stdout != "line 299 level=info\nline 300 level=ERROR\n" {
		t.Fatalf("tail: %q", r.Stdout)
	}

	r = builtinReq(t, roots, "tail_file", `{"root":"app","path":"inside-link","lines":1}`)
	if r.Stdout != "line 300 level=ERROR\n" {
		t.Fatalf("tail through an inside link: %+v", r)
	}

	r = builtinReq(t, roots, "read_file", `{"root":"app","path":"logs/app.log","offset":0,"length":7}`)
	if r.Stdout != "line 1 " || !r.Truncated {
		t.Fatalf("read_file: %+v", r)
	}

	r = builtinReq(t, roots, "grep", `{"root":"app","pattern":"level=ERROR","limit":3}`)
	if strings.Count(r.Stdout, "\n") != 3 || !strings.HasPrefix(r.Stdout, "logs/app.log:50:") {
		t.Fatalf("grep: %q", r.Stdout)
	}
	r = builtinReq(t, roots, "grep", `{"root":"app","pattern":"error","ignore_case":true,"name":"a.log"}`)
	if r.Stdout != "logs/old/a.log:1:ERROR old\n" {
		t.Fatalf("grep name filter: %q", r.Stdout)
	}

	r = builtinReq(t, roots, "find", `{"root":"app","name":"*.log","type":"file"}`)
	if r.Stdout != "logs/app.log\nlogs/old/a.log\n" {
		t.Fatalf("find: %q", r.Stdout)
	}

	r = builtinReq(t, roots, "stat", `{"root":"app","path":"abs-link"}`)
	var st entry
	if json.Unmarshal([]byte(r.Stdout), &st) != nil || st.Type != "symlink" {
		t.Fatalf("stat: %+v", r)
	}

	r = builtinReq(t, roots, "checksum", `{"root":"app","path":"logs/old/a.log"}`)
	if !strings.Contains(r.Stdout, `"size":10`) {
		t.Fatalf("checksum: %+v", r)
	}

	r = builtinReq(t, roots, "disk_usage", `{"root":"app"}`)
	var du struct {
		Files int64 `json:"files"`
		Dirs  int64 `json:"dirs"`
	}
	if json.Unmarshal([]byte(r.Stdout), &du) != nil || du.Files != 3 || du.Dirs != 2 {
		t.Fatalf("disk_usage: %+v", r)
	}

	r = builtinReq(t, roots, "read_file", `{"root":"app","path":"nope"}`)
	if r.OK || r.Error.Code != protocol.CodeNotFound {
		t.Fatalf("missing file: %+v", r)
	}
}

// Paging: offset and next_offset walk every result exactly once, and only
// a limit that actually cut something gives a next_offset.
func TestBuiltinPaging(t *testing.T) {
	root, _ := fixture(t)
	roots := map[string]string{"app": root}

	pages := func(tool, params string, limit int) (joined string, calls int) {
		t.Helper()
		offset := 0
		for {
			calls++
			r := builtinReq(t, roots, tool, fmt.Sprintf(`{"root":"app",%s,"limit":%d,"offset":%d}`, params, limit, offset))
			if !r.OK {
				t.Fatalf("%s offset %d: %+v", tool, offset, r)
			}
			joined += r.Stdout
			if r.NextOffset == 0 {
				if r.Truncated {
					t.Fatalf("%s: last page is truncated with no next_offset", tool)
				}
				return joined, calls
			}
			if !r.Truncated || r.NextOffset != offset+limit {
				t.Fatalf("%s offset %d: next_offset %d, truncated %v", tool, offset, r.NextOffset, r.Truncated)
			}
			offset = r.NextOffset
		}
	}
	for _, c := range []struct {
		tool, params string
		calls        int
	}{
		{"grep", `"pattern":"level=ERROR|ERROR old"`, 3}, // 7 matches, 3 a page
		{"find", `"type":"any"`, 0},
	} {
		all := builtinReq(t, roots, c.tool, `{"root":"app",`+c.params+`,"limit":1000}`)
		if all.Truncated || all.NextOffset != 0 || all.Stdout == "" {
			t.Fatalf("%s whole: %+v", c.tool, all)
		}
		got, calls := pages(c.tool, c.params, 3)
		if got != all.Stdout {
			t.Errorf("%s pages:\n%s\nwant\n%s", c.tool, got, all.Stdout)
		}
		if want := (strings.Count(all.Stdout, "\n") + 2) / 3; calls != want && calls != want+1 {
			t.Errorf("%s took %d calls for %d results", c.tool, calls, strings.Count(all.Stdout, "\n"))
		}
	}
	// A limit that exactly fits has no next page.
	if r := builtinReq(t, roots, "find", `{"root":"app","name":"*.log","type":"file","limit":2}`); r.NextOffset != 0 || r.Truncated {
		t.Errorf("exact fit: %+v", r)
	}
	if r := builtinReq(t, roots, "find", `{"root":"app","type":"any","offset":5000}`); !r.OK || r.Stdout != "" || r.NextOffset != 0 {
		t.Errorf("past the end: %+v", r)
	}

	var names []string
	for offset := 0; ; {
		r := builtinReq(t, roots, "list_dir", fmt.Sprintf(`{"root":"app","limit":2,"offset":%d}`, offset))
		var ld struct {
			Entries    []entry `json:"entries"`
			Truncated  bool    `json:"truncated"`
			NextOffset int     `json:"next_offset"`
		}
		if !r.OK || json.Unmarshal([]byte(r.Stdout), &ld) != nil {
			t.Fatalf("list_dir offset %d: %+v", offset, r)
		}
		for _, e := range ld.Entries {
			names = append(names, e.Name)
		}
		if ld.NextOffset == 0 {
			break
		}
		offset = ld.NextOffset
	}
	if strings.Join(names, " ") != "abs-link bin.dat inside-link logs rel-escape" {
		t.Errorf("list_dir pages: %v", names)
	}
}
