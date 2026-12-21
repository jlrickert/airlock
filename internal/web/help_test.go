package web

import (
	"net/http"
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
	for _, path := range []string{
		"/",
		"/security",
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
	expect(t, h.do(req{method: "GET", path: "/"}), 200, `<script src="/static/help.js" type="module"></script>`)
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
