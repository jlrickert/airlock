package web

import (
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// These tests keep the pages built from the blocks in templates/blocks,
// and keep the markup, the stylesheet and the scripts in step, so that the
// drift the blocks replaced does not come back one page at a time.

var (
	classAttrRe = regexp.MustCompile(`(?s)class="((?:[^"{]|\{\{.*?\}\})*)"`)
	actionRe    = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	classArgRe  = regexp.MustCompile(`\((?:class|badge) "([^"]*)"`)
	liveBadgeRe = regexp.MustCompile(`\(livebadge \S+ "([^"]*)"`)
	goClassRe   = regexp.MustCompile(`\bClass: "([^"]*)"`)
	jsClassRe   = regexp.MustCompile(`classList\.(?:add|toggle)\("([^"]*)"`)
	cssClassRe  = regexp.MustCompile(`\.([a-zA-Z][\w-]*)`)
	cssSkipRe   = regexp.MustCompile(`(?s)/\*.*?\*/|url\([^)]*\)|"[^"]*"`)
	dataAttrRe  = regexp.MustCompile(`\bdata-([a-z][a-z-]*)`)
)

// foreignClasses are classes in app.css that another's markup carries:
// xterm.js draws the recording's screen.
var foreignClasses = []string{"xterm"}

// templateFiles is every template, by its path under templates/.
func templateFiles(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(templateFS, "templates", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := templateFS.ReadFile(p)
		out[strings.TrimPrefix(p, "templates/")] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// scripts is the text of every script of our own, not the vendored ones.
func scripts(t *testing.T) string {
	t.Helper()
	names, err := fs.Glob(staticFS, "static/*.js")
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, n := range names {
		b, err := staticFS.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		all.Write(b)
	}
	return all.String()
}

func stylesheet(t *testing.T) string {
	t.Helper()
	b, err := staticFS.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestPagesUseBlocks: a page draws its head, sections, fields, dialogs and
// CSRF fields with the blocks, never by hand.
func TestPagesUseBlocks(t *testing.T) {
	byHand := map[string]string{
		"(dict ":                    "dict is gone; blocks take typed values",
		`class="unit"`:              "a section card: use section",
		`class="unit `:              "a section card: use section",
		"<dialog":                   "a dialog: use confirm",
		`name="csrf"`:               `a CSRF field: use template "csrf"`,
		`class="field`:              "a form field: use field",
		`<header class="page-head"`: "a page head: use pagehead",
	}
	for name, text := range templateFiles(t) {
		if strings.HasPrefix(name, "blocks/") {
			continue
		}
		for s, why := range byHand {
			if strings.Contains(text, s) {
				t.Errorf("%s has %s (%s)", name, s, why)
			}
		}
		if strings.HasPrefix(name, "page-") && !strings.Contains(text, `template "pagehead"`) {
			t.Errorf("%s does not use pagehead", name)
		}
	}
}

// usedClasses is every class the markup can carry: the words of each class
// attribute outside its actions, the classes given to blocks (class, badge,
// livebadge), those set in Go (Class: "…") and those a script adds.
func usedClasses(t *testing.T) map[string]bool {
	t.Helper()
	used := map[string]bool{}
	add := func(list string) {
		for c := range strings.FieldsSeq(list) {
			used[c] = true
		}
	}
	for _, text := range templateFiles(t) {
		for _, m := range classAttrRe.FindAllStringSubmatch(text, -1) {
			add(actionRe.ReplaceAllString(m[1], " "))
		}
		for _, re := range []*regexp.Regexp{classArgRe, liveBadgeRe} {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				add(m[1])
			}
		}
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if path.Ext(e.Name()) != ".go" || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range goClassRe.FindAllStringSubmatch(string(b), -1) {
			add(m[1])
		}
	}
	for _, m := range jsClassRe.FindAllStringSubmatch(scripts(t), -1) {
		add(m[1])
	}
	return used
}

// TestClassesMatchStylesheet: every class the markup carries is styled, and
// every class app.css styles is carried by something.
func TestClassesMatchStylesheet(t *testing.T) {
	used := usedClasses(t)
	styled := map[string]bool{}
	for _, m := range cssClassRe.FindAllStringSubmatch(cssSkipRe.ReplaceAllString(stylesheet(t), ""), -1) {
		styled[m[1]] = true
	}
	for c := range used {
		if !styled[c] {
			t.Errorf("class %q is in the markup but not in app.css", c)
		}
	}
	for c := range styled {
		if !used[c] && !slices.Contains(foreignClasses, c) {
			t.Errorf("class %q is in app.css but nothing carries it", c)
		}
	}
}

// TestDataAttributesRead: every data-* attribute in the markup is read, by
// a script (as data-NAME, dataset.camelName, or camelName as a key of
// dataset) or by app.css.
func TestDataAttributesRead(t *testing.T) {
	js, css := scripts(t), stylesheet(t)
	seen := map[string]bool{}
	for name, text := range templateFiles(t) {
		for _, m := range dataAttrRe.FindAllStringSubmatch(text, -1) {
			attr := m[1]
			if seen[attr] {
				continue
			}
			seen[attr] = true
			parts := strings.Split(attr, "-")
			camel := parts[0]
			for _, p := range parts[1:] {
				camel += strings.ToUpper(p[:1]) + p[1:]
			}
			read := regexp.MustCompile(`\bdata-` + attr + `\b[^-]|dataset\.` + camel + `\b|\b` + camel + `:|[{,]\s*` + camel + `\s*[,}]`)
			if !read.MatchString(js) && !strings.Contains(css, "[data-"+attr) {
				t.Errorf("%s: data-%s is read by no script and no style", name, attr)
			}
		}
	}
}

// TestEditOrder: the Overview's edit dialogs cover every part, once.
func TestEditOrder(t *testing.T) {
	if len(editOrder) != len(editParts) {
		t.Fatalf("editOrder has %d parts, editParts %d", len(editOrder), len(editParts))
	}
	for _, p := range editOrder {
		if _, ok := editParts[p]; !ok {
			t.Errorf("editOrder names %q, which editParts lacks", p)
		}
	}
}
