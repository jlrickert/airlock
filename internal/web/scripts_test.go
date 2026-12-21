package web

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

func defJSON(t *testing.T, name, desc string) string {
	t.Helper()
	d, _, _ := spec.Starter(name, "shell")
	d.Description = desc
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestScriptPages(t *testing.T) {
	h := setup(t, nil)
	if w := h.do(req{method: "GET", path: "/scripts"}); w.Code != http.StatusSeeOther {
		t.Fatalf("anonymous: %d", w.Code)
	}
	h.login(testPassword)
	expect(t, h.do(req{method: "GET", path: "/scripts"}), 200, `href="/builtins/read_file"`, `<h2>All tools</h2>`, `<span class="count" role="status">8<`, `aria-label="About tags and built-ins"`, `aria-current="page"`)

	// Opening the editor checks the name and type first.
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=Bad&type=shell"}), 422, "lowercase letters")
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=read_file&type=shell"}), 422, "name of a built-in")
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=disk_free&type=cobol"}), 422, "Choose one")
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=disk_free&type=python"}), 200, "New script", "AIRLOCK_PARAMS", `hx-post="/scripts/validate"`)

	// Create.
	form := url.Values{"name": {"disk_free"}, "definition": {defJSON(t, "disk_free", "Free disk space.")}, "body": {"df -h\r\n"}, "note": {"first"}}
	seeOther(t, h.post("/scripts", form), "/scripts/disk_free?notice=script-saved")
	sc, v, err := h.st.GetScript("disk_free")
	if err != nil || sc.Current != 1 || string(v.Body) != "df -h\n" || v.Note != "first" {
		t.Fatalf("saved %+v %+v %v", sc, v, err)
	}
	expect(t, h.post("/scripts", form), http.StatusConflict, "already a script")
	expect(t, h.do(req{method: "GET", path: "/scripts/new?name=disk_free&type=shell"}), 422, "already a script")
	expect(t, h.do(req{method: "GET", path: "/scripts"}), 200, "/scripts/disk_free", "Free disk space.")
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free?notice=script-saved"}), 200, "Saved. The new version is live.", "Free disk space.")
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/source"}), 200, "df -h", `aria-current="page">Source`)
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/history"}), 200, "first")

	// Update needs the editor's base version.
	edit := h.do(req{method: "GET", path: "/scripts/disk_free/edit"})
	expect(t, edit, 200, `name="base" value="1"`, "df -h")
	form = url.Values{"definition": {defJSON(t, "disk_free", "Free disk space.")}, "body": {"df -h /\n"}, "base": {"1"}}
	seeOther(t, h.post("/scripts/disk_free", form), "/scripts/disk_free?notice=script-saved")
	// A second save from the same base is held back once, then goes ahead.
	form.Set("body", "df -hT /\n")
	expect(t, h.post("/scripts/disk_free", form), http.StatusConflict, "Version 2 was saved after you opened the editor", `name="base" value="2"`, "df -hT /")
	form.Set("base", "2")
	seeOther(t, h.post("/scripts/disk_free", form), "/scripts/disk_free?notice=script-saved")
	if sc, _, _ := h.st.GetScript("disk_free"); sc.Latest != 3 || sc.Current != 3 {
		t.Fatalf("after updates: %+v", sc)
	}

	// Refused saves keep the text and say why.
	bad := url.Values{"definition": {`{"name":"disk_free","bogus":1}`}, "body": {"echo <hi>\n"}, "base": {"3"}}
	expect(t, h.post("/scripts/disk_free", bad), 422, "not valid JSON", html.EscapeString(`"bogus":1`), "echo &lt;hi&gt;")
	bad.Set("definition", defJSON(t, "other_name", "x"))
	expect(t, h.post("/scripts/disk_free", bad), 422, "must stay")
	bad.Set("definition", defJSON(t, "disk_free", "x"))
	bad.Set("body", "")
	expect(t, h.post("/scripts/disk_free", bad), 422, "body is empty")
	bad = url.Values{"name": {"bad_args"}, "definition": {strings.Replace(defJSON(t, "bad_args", "x"), `"params"`, `"args":["{nope}"],"params"`, 1)}, "body": {"x\n"}}
	expect(t, h.post("/scripts", bad), 422, "nope")
	if _, _, err := h.st.GetScript("bad_args"); err == nil {
		t.Fatal("a refused script was saved")
	}
	expect(t, h.do(req{method: "POST", path: "/scripts/disk_free", form: url.Values{"definition": form["definition"], "body": {"x\n"}, "base": {"3"}}}), http.StatusForbidden)

	// The live check answers a fragment.
	check := func(name, def, body string, want ...string) {
		t.Helper()
		w := h.do(req{method: "POST", path: "/scripts/validate", form: url.Values{"name": {name}, "definition": {def}, "body": {body}},
			header: map[string]string{"X-CSRF-Token": h.csrf(), "HX-Request": "true"}})
		expect(t, w, 200, want...)
		if strings.Contains(w.Body.String(), "<html") {
			t.Fatalf("validate answered a whole page:\n%s", w.Body)
		}
	}
	check("disk_free", defJSON(t, "disk_free", "x"), "df\n", "Valid")
	check("disk_free", "{", "df\n", "1 problem", "not valid JSON")
	check("disk_free", defJSON(t, "disk_free", "x")+"{}", "df\n", "text after its closing brace")
	check("disk_free", defJSON(t, "other", "x"), "df\n", "must stay")

	// History, diff and rollback.
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/history"}), 200, "Make version 1 live?", "/scripts/disk_free/diff?from=2&amp;to=3")
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/source?version=1"}), 200, "This is version 1", "Edit from version 1", `aria-label="Script">df -h
<`,
		`href="/scripts/disk_free/history?version=1"`)
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/edit?version=1"}), 200, "From version 1", `name="base" value="3"`)
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free?version=9"}), 404)
	expect(t, h.do(req{method: "GET", path: "/scripts/nope"}), 404)
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/diff?from=1&to=3"}), 200,
		`<tr class="del"><td class="num">1</td>`, ">df -h</td>", `<tr class="add">`, ">df -hT /</td>", "@@ -1,1 +1,1 @@", "unchanged")
	expect(t, h.do(req{method: "GET", path: "/scripts/disk_free/diff"}), 200, "from version 2 to 3")
	seeOther(t, h.post("/scripts/disk_free/rollback", url.Values{"version": {"1"}}), "/scripts/disk_free/history?notice=script-rolled-back")
	if sc, _, _ := h.st.GetScript("disk_free"); sc.Current != 1 || sc.Latest != 3 {
		t.Fatalf("after rollback: %+v", sc)
	}
	expect(t, h.post("/scripts/disk_free/rollback", url.Values{"version": {"9"}}), 404)
	expect(t, h.post("/scripts/disk_free/rollback", url.Values{"version": {"x"}}), 404)

	seeOther(t, h.post("/scripts/disk_free/delete", nil), "/scripts?notice=script-deleted")
	expect(t, h.post("/scripts/disk_free/delete", nil), 404)
	for _, want := range [][]string{
		{"msg=script_save", "subject=disk_free", "version=3"},
		{"msg=script_rollback", "subject=disk_free", "version=1"},
		{"msg=script_delete", "subject=disk_free"},
	} {
		if !h.audited(append(want, "via=web", "ok=true")...) {
			t.Errorf("audit lacks %q:\n%s", want, h.audit)
		}
	}
}

func TestBuiltinPages(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	tail := h.do(req{method: "GET", path: "/builtins/tail_file"})
	expect(t, tail, 200, "<code>root</code>", "required", "read-only", `<a href="/scripts?kind=builtin">Built-ins</a>`,
		`<a href="/scripts" aria-current="page">Scripts</a>`)
	expect(t, h.do(req{method: "GET", path: "/builtins/nope"}), 404)
}

// TestCatalogPagesHaveNoInlineScript renders every new page, including the
// refusals, through the inline-script check.
func TestCatalogPagesHaveNoInlineScript(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	d, _, _ := spec.Starter("uptime", "shell")
	for i := range 2 {
		if _, err := h.st.SaveScript(d, []byte("uptime "+strconv.Itoa(i)+"\n"), store.ScriptEdit{}); err != nil {
			t.Fatal(err)
		}
	}
	pages := map[string]string{}
	for _, p := range []string{"/scripts", "/scripts/new?name=x_y&type=bash", "/scripts/new?name=X", "/scripts/uptime",
		"/scripts/uptime?version=1", "/scripts/uptime/edit", "/scripts/uptime/diff", "/builtins/grep",
		"/scripts/new", "/scripts/new?name=Bad", "/scripts/new?name=a_b&new_tags=x", "/scripts/new?name=s_s&type=bash&stream=1",
		"/scripts/uptime/source", "/scripts/uptime/history", "/scripts/uptime/access", "/scripts?tag=script&type=shell&q=up"} {
		pages[p] = h.do(req{method: "GET", path: p}).Body.String()
	}
	pages["refused save"] = h.post("/scripts/uptime", url.Values{"definition": {"{"}, "body": {"x"}}).Body.String()
	for name, body := range pages {
		if !strings.Contains(body, "<!doctype html>") {
			t.Fatalf("%s: not a page:\n%s", name, body)
		}
		checkNoInline(t, name, body)
	}
}
