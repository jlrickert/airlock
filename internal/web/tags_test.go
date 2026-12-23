package web

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// saveTagged saves a script with the given type and tags.
func saveTagged(t *testing.T, st *store.Store, name, typ string, writes bool, tags ...string) {
	t.Helper()
	d, body, ok := spec.Starter(name, typ)
	if !ok {
		t.Fatalf("no starter for %s", typ)
	}
	d.Tags, d.Writes = tags, writes
	if _, err := st.SaveScript(d, []byte(body), store.ScriptEdit{}); err != nil {
		t.Fatal(err)
	}
}

// listed reports which of names the scripts page lists, in order.
func listed(t *testing.T, h *harness, query string, names ...string) string {
	t.Helper()
	w := h.do(req{method: "GET", path: "/scripts" + query})
	expect(t, w, 200)
	checkNoInline(t, query, w.Body.String())
	var got []string
	for _, n := range names {
		if strings.Contains(w.Body.String(), `/`+n+`"><code>`+n+`</code>`) {
			got = append(got, n)
		}
	}
	return strings.Join(got, " ")
}

func TestScriptFilters(t *testing.T) {
	h := setup(t, nil)
	saveTagged(t, h.st, "nightly_backup", "shell", true, "db", "risky")
	saveTagged(t, h.st, "db_size", "python", false, "db")
	saveTagged(t, h.st, "restart_app", "bash", true, "ops")
	h.login(testPassword)

	names := []string{"nightly_backup", "db_size", "restart_app", "read_file"}
	for query, want := range map[string]string{
		"":                          "nightly_backup db_size restart_app read_file",
		"?q=db":                     "nightly_backup db_size",
		"?q=OPS":                    "restart_app",
		"?tag=db":                   "nightly_backup db_size",
		"?tag=db&tag=risky":         "nightly_backup",
		"?tag=files":                "read_file",
		"?tag=builtin":              "read_file",
		"?tag=script":               "nightly_backup db_size restart_app",
		"?tag=python":               "db_size",
		"?tag=writes&q=db":          "nightly_backup",
		"?type=python":              "db_size",
		"?type=built-in":            "read_file",
		"?type=cobol":               "nightly_backup db_size restart_app read_file",
		"?kind=script":              "nightly_backup db_size restart_app",
		"?kind=builtin":             "read_file",
		"?writes=1":                 "nightly_backup restart_app",
		"?writes=1&tag=ops":         "restart_app",
		"?q=nothing-like-it":        "",
		"?tag=db&kind=builtin":      "",
		"?tag=":                     "nightly_backup db_size restart_app read_file",
		"?tag=db&type=shell&q=x":    "",
		"?tag=no-tag-like-this-one": "",
	} {
		if got := listed(t, h, query, names...); got != want {
			t.Errorf("%q lists %q, want %q", query, got, want)
		}
	}

	// The count, the filters in force with links that drop them, and tags that add one.
	w := h.do(req{method: "GET", path: "/scripts?tag=db&q=size"})
	expect(t, w, 200, `role="status">1 of 11<`, `href="/scripts?q=size">tag: db`, `href="/scripts?tag=db">search: size`,
		`<option value="risky">`, `<input type="hidden" name="tag" value="db">`)
	if strings.Contains(w.Body.String(), `<option value="db">`) {
		t.Fatal("a tag in force is offered again")
	}
	// A tag chip in a row adds that filter; airlock's own tags are not chips.
	all := h.do(req{method: "GET", path: "/scripts"})
	expect(t, all, 200, `href="/scripts?tag=risky"`, `href="/scripts?tag=files"`)
	if strings.Contains(all.Body.String(), `href="/scripts?tag=script"`) {
		t.Fatal("an automatic tag is a chip")
	}
}

func TestNewScriptModal(t *testing.T) {
	h := setup(t, nil)
	saveTagged(t, h.st, "taken", "shell", false, "ops")
	h.login(testPassword)

	// The button opens the dialog in place; without a name the dialog page is
	// the list with the dialog open, offering the tags in use.
	expect(t, h.do(req{method: "GET", path: "/scripts"}), 200, `commandfor="new-script" command="show-modal"`, `<dialog class="confirm" id="new-script"`,
		`<input type="checkbox" name="tags" value="ops">`, `name="new_tags"`)
	w := h.do(req{method: "GET", path: "/scripts/new"})
	expect(t, w, 200, `id="new-script"`, ` open>`, `action="/scripts/new"`)

	// Refusals come back with the dialog open and the error on its field.
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=Bad&type=shell"}), http.StatusUnprocessableEntity, ` open>`, "lowercase letters", `value="Bad"`)
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=taken&type=shell"}), http.StatusUnprocessableEntity, "already a script named taken")
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=ok_one&type=shell&new_tags=writes"}), http.StatusUnprocessableEntity,
		"writes is set by airlock", `value="writes"`)
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=ok_one&type=shell&new_tags=no%2Fslash"}), http.StatusUnprocessableEntity, "Tags:", `aria-invalid="true"`)

	// A good one opens the editor with the tags in place, ticked and new,
	// and saves nothing.
	w = h.do(req{method: "GET", path: "/scripts/new?name=ok_one&type=python&tags=ops&new_tags=DB,+low"})
	expect(t, w, 200, "New script", `name="tags" value="db" checked`, `name="tags" value="low" checked`, `name="tags" value="ops" checked`)
	if strings.Contains(w.Body.String(), `&#34;tags&#34;`) {
		t.Error("the editor's definition text still holds the tags; the chips hold them")
	}
	if _, _, err := h.st.GetScript("ok_one"); err == nil {
		t.Fatal("opening the editor saved the script")
	}
	// A stream script starts as one.
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=pipe_it&type=bash&stream=1"}), 200, `&#34;stream&#34;: true`, "A stream script")
}

func TestScriptTabs(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	saveTagged(t, rm.st, "db_size", "shell", false, "db")
	for _, tok := range []store.Token{
		{Name: "all", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true}},
		{Name: "db", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{Tags: []string{"db"}}},
		{Name: "named", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{Names: []string{"uptime"}}},
		{Name: "nodb", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"web-1"}}, Tools: store.Scope{All: true, DenyTags: []string{"db"}}},
	} {
		if _, _, err := rm.st.CreateToken(tok); err != nil {
			t.Fatal(err)
		}
	}
	rm.login(testPassword)

	tabs := []string{`<li><a href="/scripts/db_size"`, `href="/scripts/db_size/source"`, `href="/scripts/db_size/history"`, `href="/scripts/db_size/access"`}
	expect(t, rm.do(req{method: "GET", path: "/scripts/db_size"}), 200, append(tabs, `aria-current="page">Overview`, `href="/scripts?tag=db"`)...)
	access := rm.do(req{method: "GET", path: "/scripts/db_size/access"})
	expect(t, access, 200, `aria-current="page">Access`, `href="/tokens/all/tools"`, ">all<", `href="/tokens/db/tools"`, "by tag db")
	for _, not := range []string{`/tokens/named/tools`, `/tokens/nodb/tools`} {
		if strings.Contains(access.Body.String(), not) {
			t.Fatalf("%s is listed", not)
		}
	}
	expect(t, rm.do(req{method: "GET", path: "/scripts/uptime/access"}), 200, `href="/tokens/named/tools"`, "by name", `href="/tokens/nodb/tools"`)
	expect(t, rm.do(req{method: "GET", path: "/scripts/nope/access"}), 404)
	// An old version keeps ?version=N on its tabs.
	saveTagged(t, rm.st, "db_size", "shell", false, "db", "v2")
	expect(t, rm.do(req{method: "GET", path: "/scripts/db_size/source?version=1"}), 200, `href="/scripts/db_size/history?version=1"`, "This is version 1")
}

// reachOf posts the token form's choosers to the summary and answers it.
func reachOf(t *testing.T, rm *remote, form url.Values, want ...string) string {
	t.Helper()
	w := rm.post("/tokens/new/reach", form)
	expect(t, w, 200, want...)
	if strings.Contains(w.Body.String(), "<html") {
		t.Fatalf("the summary answered a whole page:\n%s", w.Body)
	}
	return w.Body.String()
}

func TestTokenForm(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	rm.connection("web-2", newHostKey(t))
	for name, tags := range map[string][]string{"web-1": {"dev", "web"}, "web-2": {"dev", "prod"}} {
		if _, err := rm.st.UpdateConnection(name, func(c *store.Connection) error { c.Tags = tags; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	saveTagged(t, rm.st, "db_size", "shell", false, "db")
	saveTagged(t, rm.st, "db_wipe", "shell", true, "db")
	rm.login(testPassword)

	// The form offers every tag in use, with its count, and every name,
	// each with a — / Allow / Deny set; the search box waits for its script.
	form := rm.do(req{method: "GET", path: "/tokens/new"})
	expect(t, form, 200, `name="conn-tag:dev"`, "2 connections", `name="conn-tag:prod"`, "1 connection", `name="conn:web-1"`,
		`name="tool-tag:db"`, "2 tools", `name="tool-tag:writes"`, `title="airlock sets this tag itself">auto`, `name="tool:read_file"`,
		`role="radiogroup" aria-label="Tag dev"`, `value="deny"`, `<search class="picker-search" hidden`,
		`hx-post="/tokens/new/reach"`, `id="reach-now"`)
	checkNoInline(t, "/tokens/new", form.Body.String())

	// The summary says what the choices reach, and what deny took away.
	reachOf(t, rm, url.Values{"conn-tag:dev": {"allow"}, "conn-tag:prod": {"deny"}, "tool-tag:db": {"allow"}, "tool-tag:writes": {"deny"}},
		"<dt>Connections</dt>", "<code>web-1</code> <small>by tag dev</small>", "<code>web-2</code> <small>denied by tag prod</small>",
		"<code>db_size</code> <small>by tag db</small>", "<code>db_wipe</code> <small>denied by tag writes</small>")
	got := reachOf(t, rm, url.Values{"all_connections": {"1"}, "conn:web-2": {"deny"}, "all_tools": {"1"}}, "web-1</code> <small>all")
	if strings.Contains(got, "web-2</code> <small>all") {
		t.Fatal("a denied connection is reached")
	}
	reachOf(t, rm, url.Values{}, "<dd>0</dd>")

	// Created from the choosers.
	w := rm.post("/tokens", url.Values{"name": {"dbonly"}, "conn-tag:dev": {"allow"}, "conn:web-2": {"deny"}, "tool-tag:db": {"allow"},
		"tool-tag:writes": {"deny"}, "tool:uptime": {""}, "expires": {"30d"}})
	expect(t, w, http.StatusCreated, "Copy it now")
	tok, err := rm.st.GetToken("dbonly")
	if err != nil || !slices.Equal(tok.Connections.Tags, []string{"dev"}) || !slices.Equal(tok.Connections.DenyNames, []string{"web-2"}) ||
		!slices.Equal(tok.Tools.Tags, []string{"db"}) || !slices.Equal(tok.Tools.DenyTags, []string{"writes"}) || tok.Tools.All || len(tok.Tools.Names) != 0 {
		t.Fatalf("token %+v %v", tok, err)
	}
	expect(t, rm.post("/tokens", url.Values{"name": {"bad"}, "conn:web-1": {"allow"}, "expires": {"30d"}}), 422, "Choose the tools the token may call")
	expect(t, rm.post("/tokens", url.Values{"name": {"bad"}, "tool:uptime": {"allow"}, "expires": {"30d"}}), 422, "Choose the connections the token reaches")

	// Tabs, each its own URL; the overview and the list show allow and deny.
	tabs := []string{`<li><a href="/tokens/dbonly"`, `href="/tokens/dbonly/settings"`, `href="/tokens/dbonly/tools"`, `href="/tokens/dbonly/activity"`}
	expect(t, rm.do(req{method: "GET", path: "/tokens/dbonly"}), 200, append(tabs, `aria-current="page">Overview`,
		`<span class="chip">tag:dev</span>`, `<span class="chip deny"><span class="visually-hidden">denied </span>web-2</span>`, "1 now")...)
	settings := rm.do(req{method: "GET", path: "/tokens/dbonly/settings"})
	expect(t, settings, 200, `aria-current="page">Settings`, `name="conn-tag:dev" value="allow" checked`, `name="conn:web-2" value="deny" checked`,
		`name="tool-tag:writes" value="deny" checked`, "<code>db_size</code> <small>by tag db</small>")
	tools := rm.do(req{method: "GET", path: "/tokens/dbonly/tools"})
	expect(t, tools, 200, `aria-current="page">Tools`, `href="/scripts/db_size"`, "by tag db", `href="/connections/web-1"`,
		`<h2>Denied</h2>`, "<code>db_wipe</code>", "denied by tag writes")
	if strings.Contains(tools.Body.String(), `href="/scripts/db_wipe"`) || strings.Contains(tools.Body.String(), "/builtins/") {
		t.Fatal("the tools tab lists a tool the token may not call")
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/dbonly/activity"}), 200, `aria-current="page">Activity`, "Nothing recent for this token", `href="/audit?actor=dbonly"`)
	expect(t, rm.do(req{method: "GET", path: "/tokens/nope/tools"}), 404)
	expect(t, rm.do(req{method: "GET", path: "/tokens"}), 200, `<span class="chip">tag:db</span>`, "denied </span>tag:writes")

	// Saving goes back to Settings; a refusal stays on it.
	seeOther(t, rm.post("/tokens/dbonly", url.Values{"conn:web-1": {"allow"}, "tool-tag:db": {"allow"}, "expires": {"keep"}}),
		"/tokens/dbonly/settings?notice=token-saved")
	if tok, _ := rm.st.GetToken("dbonly"); len(tok.Tools.DenyTags) != 0 || len(tok.Connections.Tags) != 0 || !slices.Equal(tok.Connections.Names, []string{"web-1"}) {
		t.Fatalf("after update %+v", tok)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/dbonly/tools"}), 200, "db_wipe")
	expect(t, rm.post("/tokens/dbonly", url.Values{"conn:web-1": {"allow"}, "expires": {"keep"}}), 422, `aria-current="page">Settings`,
		"all of them, or some by tag or by name")
	// All drops what is allowed, and keeps what is denied.
	seeOther(t, rm.post("/tokens/dbonly", url.Values{"all_connections": {"1"}, "conn:web-1": {"allow"}, "all_tools": {"1"}, "tool-tag:db": {"allow"},
		"tool:db_wipe": {"deny"}, "expires": {"keep"}}), "/tokens/dbonly/settings?notice=token-saved")
	if tok, _ := rm.st.GetToken("dbonly"); !tok.Tools.All || !tok.Connections.All || len(tok.Tools.Tags) != 0 || len(tok.Connections.Names) != 0 ||
		!slices.Equal(tok.Tools.DenyNames, []string{"db_wipe"}) {
		t.Fatalf("all kept a selector: %+v", tok)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/dbonly/tools"}), 200, "/builtins/read_file", ">all<", "denied by name")

	// A name or tag the token has that nothing carries any more is kept.
	if _, err := rm.st.UpdateToken("dbonly", func(tk *store.Token) error { tk.Connections.DenyTags = []string{"gone"}; return nil }); err != nil {
		t.Fatal(err)
	}
	expect(t, rm.do(req{method: "GET", path: "/tokens/dbonly/settings"}), 200, "(no connection has it)", `name="conn-tag:gone" value="deny" checked`)

	for _, p := range []string{"/tokens/dbonly", "/tokens/dbonly/settings", "/tokens/dbonly/tools", "/tokens/dbonly/activity", "/tokens/new"} {
		checkNoInline(t, p, rm.do(req{method: "GET", path: p}).Body.String())
	}
}

func TestConnectionTagField(t *testing.T) {
	rm := setupRemote(t, true)
	rm.credential("key")
	rm.connection("web-1", newHostKey(t))
	if _, err := rm.st.UpdateConnection("web-1", func(c *store.Connection) error { c.Tags = []string{"dev"}; return nil }); err != nil {
		t.Fatal(err)
	}
	rm.login(testPassword)

	// Settings offers the tags in use, ticked when the connection has them.
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1/settings"}), 200,
		`<input type="checkbox" name="tags" value="dev" checked>`, `name="new_tags"`, "Tags in use")
	// A tick and new tags, any case, separated by commas or spaces.
	c, _ := rm.st.GetConnection("web-1")
	f := url.Values{"host": {c.Host}, "port": {"22"}, "user": {c.User}, "credential": {c.Credential}, "runner_mode": {c.RunnerMode},
		"tags": {"dev"}, "new_tags": {"Web, prod  web"}}
	seeOther(t, rm.post("/connections/web-1", f), "/connections/web-1/settings?notice=connection-saved")
	if c, _ := rm.st.GetConnection("web-1"); !slices.Equal(c.Tags, []string{"dev", "prod", "web"}) {
		t.Fatalf("tags %v", c.Tags)
	}
	expect(t, rm.do(req{method: "GET", path: "/connections/web-1"}), 200, `href="/connections?tag=prod"`)
	// A bad tag is refused, with the field as it was sent.
	f.Set("new_tags", "no/slash")
	expect(t, rm.post("/connections/web-1", f), 422, `value="no/slash"`)
}

// TestTokenPickScale: with hundreds of connections and tools, the form
// still offers every row, the chosen ones first, and Reaches now names
// only the first few of each list.
func TestTokenPickScale(t *testing.T) {
	const n = 250
	rm := setupRemote(t, true)
	rm.credential("key")
	pk := newHostKey(t)
	for i := range n {
		rm.connection(fmt.Sprintf("c-%03d", i), pk)
		saveTagged(t, rm.st, fmt.Sprintf("t_%03d", i), "shell", false)
	}
	rm.login(testPassword)

	if _, _, err := rm.st.CreateToken(store.Token{Name: "few", Kind: store.TokenAgent, Connections: store.Scope{Names: []string{"c-123", "c-007"}, DenyNames: []string{"c-200"}},
		Tools: store.Scope{Names: []string{"t_042"}}}); err != nil {
		t.Fatal(err)
	}
	page := rm.do(req{method: "GET", path: "/tokens/few/settings"})
	body := page.Body.String()
	expect(t, page, 200, `<search class="picker-search" hidden data-picker-list="#conn-pick"`, `Chosen&nbsp;<span data-picker-chosen>3</span>`,
		fmt.Sprintf("All&nbsp;%d", n), `Chosen&nbsp;<span data-picker-chosen>1</span>`, `data-picker-set="allow"`, `role="status"`,
		`href="/tokens/few/tools">every tool, by connection`)
	if got := strings.Count(body, `name="conn:c-`) / 3; got != n {
		t.Fatalf("%d connection rows, want %d", got, n)
	}
	if got := strings.Count(body, `name="tool:t_`) / 3; got != n {
		t.Fatalf("%d tool rows, want %d", got, n)
	}
	// The chosen rows come first, in name order, then the rest.
	at := func(s string) int { return strings.Index(body, s) }
	order := []string{`name="conn:c-007"`, `name="conn:c-123"`, `name="conn:c-200"`, `name="conn:c-000"`}
	if !slices.IsSortedFunc(order, func(a, b string) int { return at(a) - at(b) }) || at(`name="tool:t_042"`) > at(`name="tool:t_000"`) {
		t.Fatal("the chosen rows are not first")
	}
	checkNoInline(t, "/tokens/few/settings", body)

	// Reaches now names ten of each list and folds the rest away.
	got := reachOf(t, rm, url.Values{"all_connections": {"1"}, "all_tools": {"1"}}, fmt.Sprintf("<dd>%d: ", n),
		fmt.Sprintf(`<summary>and %d more</summary>`, n-10), "<code>c-009</code>")
	head := got[:strings.Index(got, "<details")]
	if strings.Contains(head, "<code>c-010</code>") || strings.Count(head, "<code>c-") != 10 {
		t.Fatalf("the head of the list is not ten names:\n%s", head)
	}

	// A save reads every row: one allowed of 250 by name, the rest cleared,
	// saves just that one; a bulk Allow all posts every row it set.
	form := url.Values{"expires": {"keep"}, "tool:t_001": {"allow"}}
	for i := range n {
		form.Set(fmt.Sprintf("conn:c-%03d", i), "")
	}
	form.Set("conn:c-042", "allow")
	seeOther(t, rm.post("/tokens/few", form), "/tokens/few/settings?notice=token-saved")
	if tok, _ := rm.st.GetToken("few"); !slices.Equal(tok.Connections.Names, []string{"c-042"}) || len(tok.Connections.DenyNames) != 0 ||
		!slices.Equal(tok.Tools.Names, []string{"t_001"}) {
		t.Fatalf("after one of %d: %+v", n, tok)
	}
	for i := 100; i < 200; i++ {
		form.Set(fmt.Sprintf("conn:c-%03d", i), "allow")
	}
	seeOther(t, rm.post("/tokens/few", form), "/tokens/few/settings?notice=token-saved")
	if tok, _ := rm.st.GetToken("few"); len(tok.Connections.Names) != 101 {
		t.Fatalf("after a bulk allow: %d connections", len(tok.Connections.Names))
	}
}
