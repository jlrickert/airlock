package web

import (
	"bytes"
	"embed"
	"errors"
	"html"
	"html/template"
	"io/fs"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/human"
	"github.com/jlrickert/airlock/internal/store"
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
	// Count is shown next to the title when not zero.
	Count int
	// Current marks the entry of the page shown.
	Current bool
}

// view is what every page has, whatever it shows.
type view struct {
	Title   string
	Version string
	// Theme and Scheme are the owner's appearance settings, written on
	// <html> so the first paint is right.
	Theme, Scheme string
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
	{Title: "Scripts", URL: "/scripts"},
	{Title: "Connections", URL: "/connections"},
	{Title: "Databases", URL: "/databases"},
	{Title: "Credentials", URL: "/credentials"},
	{Title: "Tokens", URL: "/tokens"},
	{Title: "Tunnels", URL: "/tunnels"},
	{Title: "Recordings", URL: "/recordings"},
	{Title: "Audit", URL: "/audit"},
	{Title: "Vault", URL: "/vault"},
	{Title: "Security", URL: "/security"},
	{Title: "Settings", URL: "/settings"},
}

// newView starts the view of a page at path for the request's session.
func (s *Server) newView(r *http.Request, title, path string) view {
	// A notice is named by its key, so no text from the address reaches
	// the page.
	v := view{Title: title, Version: s.cfg.Version, Notice: notices[r.URL.Query().Get("notice")]}
	if ws, ok := sessionFrom(r.Context()); ok {
		v.SignedIn, v.CSRF = true, ws.CSRF
		v.Nav = make([]navItem, 0, len(nav)+1)
		for _, n := range nav {
			if n.URL == "/tunnels" && s.cfg.Owner.Tunnels == nil || n.URL == "/recordings" && s.cfg.Owner.Recordings == nil ||
				n.URL == "/databases" && s.cfg.Owner.Databases == nil {
				continue
			}
			n.Current = n.URL == path
			v.Nav = append(v.Nav, n)
			if n.URL == "/" && s.cfg.Approvals != nil {
				a := navItem{Title: "Approvals", URL: "/approvals", Count: len(s.cfg.Approvals.Pending())}
				a.Current = path == a.URL
				v.Nav = append(v.Nav, a)
			}
		}
	}
	return v
}

var funcs = template.FuncMap{
	// list makes a list of strings to range over in a template.
	"list": func(items ...string) []string { return items },
	"dec":  func(n int) int { return n - 1 },
	// has reports whether a list holds a string.
	"has": func(list []string, s string) bool { return slices.Contains(list, s) },
	// chomp drops a line's newline, for a cell that shows one line.
	"chomp":    func(s string) string { return strings.TrimSuffix(s, "\n") },
	"codeText": codeText,
	// size is a byte count for people, such as 3.4 MiB.
	"size":     func(n int) string { return human.Bytes(int64(n)) },
	"size64":   human.Bytes,
	"dburl":    databaseURL,
	"join":     func(list []string) string { return strings.Join(list, ", ") },
	"kindText": kindText,
	"when": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(timeLayout)
	},
}

// parsePages parses each page with the layout and the blocks it shares.
// Each page's set has its own part func, which renders a define of that
// set into a block's body.
func parsePages() (map[string]*template.Template, error) {
	all := template.FuncMap{"part": func(string, any) (template.HTML, error) {
		return "", errors.New("part: not bound to a page")
	}}
	maps.Copy(all, funcs)
	maps.Copy(all, uiFuncs)
	base, err := template.New("").Funcs(all).ParseFS(templateFS, "templates/layout.html", "templates/blocks/*.html")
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
		t.Funcs(template.FuncMap{"part": partFunc(t)})
		name := n[len("templates/page-") : len(n)-len(".html")]
		pages[name] = t
	}
	return pages, nil
}

// renderFragment writes one template of a page, for htmx to swap in.
func (s *Server) renderFragment(w http.ResponseWriter, page, name string, data any, code int) {
	t, ok := s.pages[page]
	if !ok {
		s.cfg.Log.Error("web: no such page", "page", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		s.cfg.Log.Error("web: render failed", "page", page, "template", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// csrfOf is the CSRF token of the request's session, for data that is also
// rendered as a fragment, without the page's view.
func csrfOf(r *http.Request) string {
	ws, _ := sessionFrom(r.Context())
	return ws.CSRF
}

// show writes the page called name, titled title, under the rail entry
// at nav, with data as its content.
func (s *Server) show(w http.ResponseWriter, r *http.Request, name, title, nav string, data any, code int) {
	v := s.newView(r, title, nav)
	v.Data = data
	s.render(w, name, v, code)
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
	if v.Theme == "" {
		st := s.cfg.Owner.Store.Settings()
		v.Theme, v.Scheme = st.Theme, st.Scheme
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

// storeError answers a failed store call: a missing thing is the 404 page,
// anything else the error page.
func (s *Server) storeError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	s.fail(w, r, err)
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	v := s.newView(r, "Not found", "")
	v.Error = "There is no page at this address."
	s.render(w, "error", v, http.StatusNotFound)
}

// codeText is plain text as markup: everything is escaped, and each
// `quoted` part becomes code. An explanation can then name a command
// without the template that holds it writing markup.
func codeText(s string) template.HTML {
	var b strings.Builder
	for i, part := range strings.Split(s, "`") {
		if i%2 == 1 && i < strings.Count(s, "`") {
			b.WriteString("<code>")
			b.WriteString(html.EscapeString(part))
			b.WriteString("</code>")
			continue
		}
		if i%2 == 1 {
			// An unpaired backquote stays a backquote.
			b.WriteString("`")
		}
		b.WriteString(html.EscapeString(part))
	}
	return template.HTML(b.String()) // #nosec G203 -- every part is escaped above
}
