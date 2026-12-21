package web

import (
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/store"
)

// TestToolTabFilters covers the filter bar on a connection's and a token's
// Tools tab: each filter narrows the rows, tag chips narrow the same tab,
// and the token tab also filters by connection.
func TestToolTabFilters(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	c2 := rm.connection("web-2", newHostKey(t))
	if _, err := rm.st.UpdateConnection(c2.Name, func(c *store.Connection) error { c.Roots = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	saveTagged(t, rm.st, "db_size", "shell", false, "db")
	saveTagged(t, rm.st, "db_wipe", "shell", true, "db", "danger")
	if _, _, err := rm.st.CreateToken(store.Token{Name: "all", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1", "web-2"}}, Tools: store.Scope{All: true}}); err != nil {
		t.Fatal(err)
	}
	rm.login(testPassword)

	// rows lists the tool links of a Tools tab.
	rows := func(path string) string {
		t.Helper()
		w := rm.do(req{method: "GET", path: path})
		expect(t, w, 200)
		body := w.Body.String()
		var names []string
		for _, n := range []string{"db_size", "db_wipe", "uptime", "read_file", "grep"} {
			if strings.Contains(body, `><code>`+n+`</code></a>`) {
				names = append(names, n)
			}
		}
		return strings.Join(names, " ")
	}

	conn := "/connections/web-1/tools"
	page := rm.do(req{method: "GET", path: conn})
	expect(t, page, 200, `hx-get="/connections/web-1/tools"`, `hx-target="#tools"`, `id="f-q"`, `<option value="builtin">built-ins</option>`,
		`href="/connections/web-1/tools?tag=db"`, `href="/run/db_wipe?connection=web-1"`)
	if strings.Contains(page.Body.String(), `value="stream"`) || strings.Contains(page.Body.String(), `id="f-connection"`) {
		t.Error("the connection tab offers the stream kind or a connection filter")
	}
	checkNoInline(t, conn, page.Body.String())
	for q, want := range map[string]string{
		"":                        "db_size db_wipe uptime read_file grep",
		"?q=db":                   "db_size db_wipe",
		"?tag=db&tag=danger":      "db_wipe",
		"?kind=builtin":           "read_file grep",
		"?kind=script&writes=1":   "db_wipe",
		"?type=shell&q=uptime":    "uptime",
		"?q=nothing-matches-this": "",
	} {
		if got := rows(conn + q); got != want {
			t.Errorf("%s%s: %q, want %q", conn, q, got, want)
		}
	}
	expect(t, rm.do(req{method: "GET", path: conn + "?tag=db"}), 200, "2 of", `href="/connections/web-1/tools?tag=db&amp;tag=danger"`,
		"tag: db", `href="/connections/web-1/tools">Clear all</a>`)
	expect(t, rm.do(req{method: "GET", path: conn + "?q=nothing"}), 200, "Nothing matches.")

	tok := "/tokens/all/tools"
	page = rm.do(req{method: "GET", path: tok})
	expect(t, page, 200, `hx-target="#tool-results"`, `id="f-connection"`, `<option value="web-2">web-2</option>`, `href="/tokens/all/tools?tag=db"`)
	checkNoInline(t, tok, page.Body.String())
	for q, want := range map[string]string{
		"":                       "db_size db_wipe uptime read_file grep",
		"?connection=web-2":      "db_size db_wipe uptime",
		"?connection=nowhere":    "db_size db_wipe uptime read_file grep",
		"?kind=builtin":          "read_file grep",
		"?tag=danger":            "db_wipe",
		"?connection=web-2&q=db": "db_size db_wipe",
	} {
		if got := rows(tok + q); got != want {
			t.Errorf("%s%s: %q, want %q", tok, q, got, want)
		}
	}
	expect(t, rm.do(req{method: "GET", path: tok + "?connection=web-2"}), 200, "on: web-2", `<option value="web-2" selected>web-2</option>`)
}
