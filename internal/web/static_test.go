package web

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

// TestVendoredHashes checks every vendored file and typeface against the
// SHA-256 recorded in vendor/README.md, and that none is unrecorded.
func TestVendoredHashes(t *testing.T) {
	readme, err := fs.ReadFile(staticFS, "static/vendor/README.md")
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `([^`]+)`[^\\n]*\\| `([0-9a-f]{64})` \\|$")
	want := map[string]string{}
	for _, m := range row.FindAllStringSubmatch(string(readme), -1) {
		want[m[1]] = m[2]
	}
	if len(want) == 0 {
		t.Fatal("no hashes in vendor/README.md")
	}
	seen := 0
	for _, dir := range []string{"static/vendor", "static/fonts"} {
		entries, err := fs.ReadDir(staticFS, dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".js") && !strings.HasSuffix(name, ".mjs") && !strings.HasSuffix(name, ".css") && !strings.HasSuffix(name, ".woff2") {
				continue
			}
			data, err := fs.ReadFile(staticFS, dir+"/"+name)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(data)
			switch h, ok := want[name]; {
			case !ok:
				t.Errorf("%s/%s has no recorded hash", dir, name)
			case h != hex.EncodeToString(sum[:]):
				t.Errorf("%s/%s: sha256 %x, recorded %s", dir, name, sum, h)
			}
			seen++
		}
	}
	if seen != len(want) {
		t.Errorf("checked %d files, README records %d", seen, len(want))
	}
}

func TestStatic(t *testing.T) {
	h := setup(t, nil)
	w := h.do(req{method: "GET", path: "/static/vendor/htmx.min.js"})
	if w.Code != 200 || w.Header().Get("ETag") == "" || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("htmx: %d %v", w.Code, w.Header())
	}
	etag := w.Header().Get("ETag")
	if w := h.do(req{method: "GET", path: "/static/vendor/htmx.min.js", header: map[string]string{"If-None-Match": etag}}); w.Code != http.StatusNotModified {
		t.Fatalf("revalidation: %d", w.Code)
	}
	for _, p := range []string{"/static/app.css", "/static/fonts/instrument-sans.woff2", "/static/favicon.svg"} {
		if w := h.do(req{method: "GET", path: p}); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	for _, p := range []string{"/static/", "/static/vendor/", "/static/vendor/README.md", "/static/fonts/commit-mono.OFL.txt", "/static/../web.go"} {
		if w := h.do(req{method: "GET", path: p}); w.Code == http.StatusOK {
			t.Errorf("%s is served", p)
		}
	}
	// Every file the layout loads is served.
	page := h.do(req{method: "GET", path: "/login"}).Body.String()
	ref := regexp.MustCompile(`(?:src|href)="(/static/[^"]+)"`)
	for _, m := range ref.FindAllStringSubmatch(page, -1) {
		if w := h.do(req{method: "GET", path: m[1]}); w.Code != 200 {
			t.Errorf("layout loads %s: %d", m[1], w.Code)
		}
	}
}
