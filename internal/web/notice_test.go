package web

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestNotices: every notice a handler sends is in the table, and every
// entry in the table is sent from somewhere. A notice is passed as a
// literal to redirectNotice or noticeURL, or picked into a variable from
// literals, so every literal in the code that is a key counts as a use.
func TestNotices(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	used := map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CompositeLit:
				// The table itself is no use of its keys.
				if _, ok := n.Type.(*ast.MapType); ok && name == "notice.go" {
					return false
				}
			case *ast.CallExpr:
				fn, ok := n.Fun.(*ast.Ident)
				if !ok || fn.Name != "redirectNotice" && fn.Name != "noticeURL" {
					return true
				}
				if lit, ok := n.Args[len(n.Args)-1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					key, _ := strconv.Unquote(lit.Value)
					if _, ok := notices[key]; !ok {
						t.Errorf("%s: notice %q is not in the table", fset.Position(lit.Pos()), key)
					}
				}
			case *ast.BasicLit:
				if n.Kind == token.STRING {
					key, _ := strconv.Unquote(n.Value)
					used[key]++
				}
			}
			return true
		})
	}
	for key := range notices {
		if used[key] == 0 {
			t.Errorf("notice %q is never sent", key)
		}
	}
}

func TestNoticeURL(t *testing.T) {
	for _, c := range [][3]string{
		{"/tokens", "token-revoked", "/tokens?notice=token-revoked"},
		{"/connections/web-1#secrets", "secret-saved", "/connections/web-1?notice=secret-saved#secrets"},
		{"/scripts/x?version=2", "script-tags-saved", "/scripts/x?version=2&notice=script-tags-saved"},
	} {
		if got := noticeURL(c[0], c[1]); got != c[2] {
			t.Errorf("noticeURL(%q, %q) = %q, want %q", c[0], c[1], got, c[2])
		}
	}
}

func TestLocalPath(t *testing.T) {
	for path, want := range map[string]bool{"/tokens": true, "/connections/web-1#secrets": true, "": false,
		"//evil.example": false, "https://evil.example": false, `/\evil.example`: false, "tokens": false} {
		if got := localPath(path); got != want {
			t.Errorf("localPath(%q) = %v", path, got)
		}
	}
}
