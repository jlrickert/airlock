package web

import (
	"bytes"
	"embed"
	"errors"
	"html/template"
	"io/fs"
	"net/http"
	"time"
)

//go:embed templates
var templateFS embed.FS

// maxFormBytes bounds a posted form.
const maxFormBytes = 1 << 20

// timeLayout is how a page prints a moment.
const timeLayout = "2006-01-02 15:04:05 UTC"

// navItem is one link in the rail.
type navItem struct {
	Title, URL string
	// Current is "page" on the page itself.
	Current string
}

// view is what every page has, whatever it shows.
type view struct {
	Title   string
	Version string
	// SignedIn adds the rail and the sign-out button. CSRF is the session's
	// token.
	SignedIn bool
	CSRF     string
	Nav      []navItem
	// Notice, Warning and Error are messages for the top of the page.
	Notice, Warning, Error string
	// Data is the page's own content.
	Data any
}

// nav is the rail. Later pages add their entries here.
var nav = []navItem{
	{Title: "Overview", URL: "/"},
	{Title: "Security", URL: "/security"},
}

// newView starts the view of a page at path for the request's session.
func (s *Server) newView(r *http.Request, title, path string) view {
	v := view{Title: title, Version: s.cfg.Version}
	if ws, ok := sessionFrom(r.Context()); ok {
		v.SignedIn, v.CSRF = true, ws.CSRF
		v.Nav = make([]navItem, len(nav))
		for i, n := range nav {
			if n.URL == path {
				n.Current = "page"
			}
			v.Nav[i] = n
		}
	}
	return v
}

var funcs = template.FuncMap{
	// dict builds the argument of a shared component from name and value
	// pairs: {{template "field" (dict "Name" "password" "Label" "Password")}}.
	"dict": func(pairs ...any) (map[string]any, error) {
		if len(pairs)%2 != 0 {
			return nil, errors.New("dict: a name has no value")
		}
		m := make(map[string]any, len(pairs)/2)
		for i := 0; i < len(pairs); i += 2 {
			name, ok := pairs[i].(string)
			if !ok {
				return nil, errors.New("dict: a name is not a string")
			}
			m[name] = pairs[i+1]
		}
		return m, nil
	},
	"when": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(timeLayout)
	},
}

// parsePages parses each page with the layout and components it shares.
func parsePages() (map[string]*template.Template, error) {
	base, err := template.New("").Funcs(funcs).ParseFS(templateFS, "templates/layout.html", "templates/components.html")
	if err != nil {
		return nil, err
	}
	names, err := fs.Glob(templateFS, "templates/page-*.html")
	if err != nil {
		return nil, err
	}
	pages := map[string]*template.Template{}
	for _, n := range names {
		t, err := template.Must(base.Clone()).ParseFS(templateFS, n)
		if err != nil {
			return nil, err
		}
		name := n[len("templates/page-") : len(n)-len(".html")]
		pages[name] = t
	}
	return pages, nil
}

// render writes a whole page. It executes into a buffer first, so a failure
// is a clean 500 and never half a page.
func (s *Server) render(w http.ResponseWriter, page string, v view, code int) {
	t, ok := s.pages[page]
	if !ok {
		s.cfg.Log.Error("web: no such page", "page", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, "layout", v); err != nil {
		s.cfg.Log.Error("web: render failed", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Pages show live state and may show secrets.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// fail answers with an error page after logging err.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, err error) {
	s.cfg.Log.Error("web: request failed", "path", r.URL.Path, "err", err)
	v := s.newView(r, "Something went wrong", "")
	v.Error = "Something went wrong. The gateway's log has the details."
	s.render(w, "error", v, http.StatusInternalServerError)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	v := s.newView(r, "Not found", "")
	v.Error = "There is no page at this address."
	s.render(w, "error", v, http.StatusNotFound)
}
