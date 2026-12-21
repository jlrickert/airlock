package web

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var helpID = regexp.MustCompile(`id="(help-[^"]+)"`)

// TestHelpButtons: explanations sit behind a "?" that opens a popover,
// with no page keeping the old intro paragraph and no help id twice.
func TestHelpButtons(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	saveTagged(t, h.st, "uptime", "shell", false, "ops")
	expect(t, h.do(req{method: "GET", path: "/tokens"}), 200,
		`<div class="titled"><h1>Tokens</h1><span class="help"><button type="button" interestfor="help-page" popovertarget="help-page" popovertargetaction="show" aria-expanded="false" aria-label="About tokens">?</button>`,
		`<span id="help-page" popover="hint" role="tooltip">`,
		// backquoted words come out as code
		`(<code>airlock token save</code>)`)
	for _, path := range []string{
		"/", "/connections", "/connections/new", "/credentials", "/credentials/new", "/tokens", "/tokens/new",
		"/scripts", "/scripts/uptime", "/scripts/uptime/access", "/scripts/uptime/edit", "/security", "/security/ssh",
		"/audit", "/vault",
	} {
		w := h.do(req{method: "GET", path: path})
		if w.Code != http.StatusOK {
			t.Errorf("%s: %d", path, w.Code)
			continue
		}
		body := w.Body.String()
		checkNoInline(t, path, body)
		if strings.Contains(body, `<p class="help"`) {
			t.Errorf("%s keeps an intro paragraph", path)
		}
		var seen []string
		for _, m := range helpID.FindAllStringSubmatch(body, -1) {
			if slices.Contains(seen, m[1]) {
				t.Errorf("%s: %s twice", path, m[1])
			}
			seen = append(seen, m[1])
		}
	}
	// The layout loads the script that keeps aria-expanded true.
	expect(t, h.do(req{method: "GET", path: "/tokens"}), 200, `<script src="/static/help.js" type="module"></script>`)
	expect(t, h.do(req{method: "GET", path: "/static/help.js"}), 200, "aria-expanded", `probe.popover = "hint"`)
}

func TestCodeText(t *testing.T) {
	for in, want := range map[string]string{
		"plain <b> & text":    "plain &lt;b&gt; &amp; text",
		"run `airlock x` now": "run <code>airlock x</code> now",
		"`<i>`":               "<code>&lt;i&gt;</code>",
		"one ` alone":         "one ` alone",
		"`a` and `b":          "<code>a</code> and `b",
	} {
		if got := string(codeText(in)); got != want {
			t.Errorf("codeText(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestFieldHelp: a field's "?" sits beside its label, and its input is
// described only by the inline hint and the error.
func TestFieldHelp(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	saveTagged(t, h.st, "uptime", "shell", false)
	body := h.do(req{method: "GET", path: "/scripts/uptime/edit"}).Body.String()
	if !strings.Contains(body, `<div class="field-head"><label for="f-note">Note (optional)</label><span class="help"><button type="button" interestfor="help-f-note"`) {
		t.Fatalf("no help beside the note's label:\n%s", body)
	}
	i := strings.Index(body, `id="f-note"`)
	tag := body[i : i+strings.Index(body[i:], ">")]
	if strings.Contains(tag, "aria-describedby") {
		t.Errorf("the note field is described by its help: %s", tag)
	}
}

// TestEditScriptTags: Edit tags on a script's page saves a new version.
func TestEditScriptTags(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	saveTagged(t, h.st, "uptime", "shell", false, "ops")
	saveTagged(t, h.st, "backup", "shell", true, "db")

	// The dialog offers the tags in use, the script's own ticked.
	expect(t, h.do(req{method: "GET", path: "/scripts/uptime"}), 200,
		`commandfor="edit-tags" command="show-modal">Edit tags</button>`, `<dialog class="confirm" id="edit-tags"`,
		`action="/scripts/uptime/tags"`, `name="tags" value="ops" checked`, `name="tags" value="db">`)

	seeOther(t, h.post("/scripts/uptime/tags", url.Values{"tags": {"ops", "db"}, "new_tags": {"Web, low"}}), "/scripts/uptime?notice=script-tags-saved")
	sc, v, err := h.st.GetScript("uptime")
	if err != nil || sc.Current != 2 || strings.Join(v.Definition.Tags, " ") != "db low ops web" || v.Note != "tags: db, low, ops, web" {
		t.Fatalf("after Edit tags: %+v %+v %v", sc, v, err)
	}
	expect(t, h.do(req{method: "GET", path: "/scripts/uptime?notice=script-tags-saved"}), 200, "Tags saved", `href="/scripts?tag=web"`)

	// The same tags again save nothing; none at all is a version too.
	seeOther(t, h.post("/scripts/uptime/tags", url.Values{"tags": {"db", "low", "ops", "web"}}), "/scripts/uptime")
	seeOther(t, h.post("/scripts/uptime/tags", url.Values{}), "/scripts/uptime?notice=script-tags-saved")
	if sc, v, _ := h.st.GetScript("uptime"); sc.Current != 3 || len(v.Definition.Tags) != 0 || v.Note != "tags: none" {
		t.Fatalf("after clearing: %+v %+v", sc, v)
	}

	// Refusals open the dialog again with the error and what was typed.
	for _, typed := range []string{"writes", "no/slash"} {
		w := h.post("/scripts/uptime/tags", url.Values{"tags": {"ops"}, "new_tags": {typed}})
		expect(t, w, http.StatusUnprocessableEntity, `id="edit-tags" aria-labelledby="edit-tags-title" open>`, "Tags:", `value="`+typed+`"`, `name="tags" value="ops" checked`)
	}
	if sc, _, _ := h.st.GetScript("uptime"); sc.Current != 3 {
		t.Fatalf("a refused edit saved: %+v", sc)
	}
	expect(t, h.post("/scripts/nope/tags", url.Values{"tags": {"ops"}}), http.StatusNotFound)

	// An older version and a built-in offer no Edit tags.
	if body := h.do(req{method: "GET", path: "/scripts/uptime?version=1"}).Body.String(); strings.Contains(body, ">Edit tags</button>") {
		t.Error("an old version offers Edit tags")
	}
	if body := h.do(req{method: "GET", path: "/builtins/grep"}).Body.String(); strings.Contains(body, "Edit tags") {
		t.Error("a built-in offers Edit tags")
	}
}

// TestEditorTagChips: the editor holds the tags as chips, not in the
// definition's text, and a save takes both.
func TestEditorTagChips(t *testing.T) {
	h := setup(t, nil)
	h.login(testPassword)
	saveTagged(t, h.st, "uptime", "shell", false, "ops")
	saveTagged(t, h.st, "backup", "shell", true, "db")

	w := h.do(req{method: "GET", path: "/scripts/uptime/edit"})
	expect(t, w, 200, `name="tags" value="ops" checked`, `name="tags" value="db">`, `name="new_tags"`)
	if strings.Contains(w.Body.String(), `&#34;tags&#34;`) {
		t.Fatal("the definition's text holds the tags")
	}

	// Ticked, typed and still written in the JSON: all three are kept.
	def := strings.Replace(defJSON(t, "uptime", "Uptime."), `"name"`, `"tags":["pasted"],"name"`, 1)
	form := url.Values{"definition": {def}, "body": {"uptime\n"}, "base": {"1"}, "tags": {"ops"}, "new_tags": {"fresh"}}
	seeOther(t, h.post("/scripts/uptime", form), "/scripts/uptime?notice=script-saved")
	if _, v, _ := h.st.GetScript("uptime"); strings.Join(v.Definition.Tags, " ") != "fresh ops pasted" {
		t.Fatalf("tags after the editor: %v", v.Definition.Tags)
	}

	// A bad tag is refused with the ticks and the text kept.
	form = url.Values{"definition": {defJSON(t, "uptime", "Uptime.")}, "body": {"uptime -p\n"}, "base": {"2"}, "tags": {"db"}, "new_tags": {"writes"}}
	expect(t, h.post("/scripts/uptime", form), http.StatusUnprocessableEntity, "writes is set by airlock", `name="tags" value="db" checked`, `value="writes"`, "uptime -p")

	// The live check reports it too.
	w = h.do(req{method: "POST", path: "/scripts/validate", form: url.Values{"name": {"uptime"}, "definition": {defJSON(t, "uptime", "Uptime.")}, "body": {"x\n"}, "new_tags": {"writes"}},
		header: map[string]string{"X-CSRF-Token": h.csrf(), "HX-Request": "true"}})
	expect(t, w, 200, "writes is set by airlock")
}
