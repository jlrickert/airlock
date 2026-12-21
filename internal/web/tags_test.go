package web

import (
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
	saveTagged(t, h.st, "db_backup", "shell", true, "db", "risky")
	saveTagged(t, h.st, "db_size", "python", false, "db")
	saveTagged(t, h.st, "restart_app", "bash", true, "ops")
	h.login(testPassword)

	names := []string{"db_backup", "db_size", "restart_app", "read_file"}
	for query, want := range map[string]string{
		"":                          "db_backup db_size restart_app read_file",
		"?q=db":                     "db_backup db_size",
		"?q=OPS":                    "restart_app",
		"?tag=db":                   "db_backup db_size",
		"?tag=db&tag=risky":         "db_backup",
		"?tag=files":                "read_file",
		"?tag=builtin":              "read_file",
		"?tag=script":               "db_backup db_size restart_app",
		"?tag=python":               "db_size",
		"?tag=writes&q=db":          "db_backup",
		"?type=python":              "db_size",
		"?type=built-in":            "read_file",
		"?type=cobol":               "db_backup db_size restart_app read_file",
		"?kind=script":              "db_backup db_size restart_app",
		"?kind=builtin":             "read_file",
		"?writes=1":                 "db_backup restart_app",
		"?writes=1&tag=ops":         "restart_app",
		"?q=nothing-like-it":        "",
		"?tag=db&kind=builtin":      "",
		"?tag=":                     "db_backup db_size restart_app read_file",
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
	expect(t, access, 200, `aria-current="page">Access`, ">all<", "by tag db")
	for _, not := range []string{`named`, `nodb`} {
		if strings.Contains(access.Body.String(), not) {
			t.Fatalf("%s is listed", not)
		}
	}
	expect(t, rm.do(req{method: "GET", path: "/scripts/uptime/access"}), 200, `named`, "by name", `nodb`)
	expect(t, rm.do(req{method: "GET", path: "/scripts/nope/access"}), 404)
	// An old version keeps ?version=N on its tabs.
	saveTagged(t, rm.st, "db_size", "shell", false, "db", "v2")
	expect(t, rm.do(req{method: "GET", path: "/scripts/db_size/source?version=1"}), 200, `href="/scripts/db_size/history?version=1"`, "This is version 1")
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
