package web

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"strings"
)

// The files under /static: the stylesheet, the scripts, the fonts and the
// icon, embedded in the binary.

//go:embed static
var staticFS embed.FS

func (s *Server) staticFiles() http.HandlerFunc {
	static, err := fs.Sub(staticFS, "static")
	if err != nil {
		// The directory is embedded at build time; this cannot fail.
		panic(err)
	}
	s.etags = staticETags(static)
	files := http.StripPrefix("/static/", http.FileServerFS(static))
	return func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/static/")
		// Served files only: no directory listings, no READMEs or licenses.
		tag, ok := s.etags[name]
		if !ok {
			s.notFound(w, r)
			return
		}
		// The browser revalidates on every use, and the entity tag turns an
		// unchanged file into a 304 with no body.
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", tag)
		files.ServeHTTP(w, r)
	}
}

// served reports whether a static file is meant for the browser.
func served(name string) bool {
	switch {
	case strings.HasSuffix(name, ".css"), strings.HasSuffix(name, ".js"), strings.HasSuffix(name, ".mjs"),
		strings.HasSuffix(name, ".woff2"), strings.HasSuffix(name, ".svg"):
		return true
	}
	return false
}

// staticETags returns an entity tag for every served file, keyed by its
// path. A tag is derived from the content, so it changes exactly when the
// file does.
func staticETags(static fs.FS) map[string]string {
	tags := map[string]string{}
	err := fs.WalkDir(static, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !served(path) {
			return err
		}
		data, err := fs.ReadFile(static, path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		tags[path] = `"` + hex.EncodeToString(sum[:16]) + `"`
		return nil
	})
	if err != nil {
		panic(err)
	}
	return tags
}
