package web

import (
	"net/url"
	"strings"
)

// A kvfield edits a NAME=value list as rows (a name and a value input
// each) or as text (one NAME=value per line). Without script only the text
// shows. With it, kv.js switches between them, carrying the content
// across, and sets NAME_mode to the one the server reads: the text area
// NAME, or the rows NAME_key and NAME_val.

// kvSpec is what a kvfield says about its list.
type kvSpec struct {
	Label, Help, Hint  string
	KeyLabel, ValLabel string
	Lines              int
	// Secret makes the values password inputs, and the field never shows
	// a value it was given.
	Secret bool
}

var kvSpecs = map[string]kvSpec{
	"vars": {Label: "Variables (optional)", Help: "Scripts get them as `AIRLOCK_VAR_NAME`. They are shown here and to you, never to agents; put passwords in Secrets.",
		Hint: "One NAME=value per line.", KeyLabel: "Name", ValLabel: "Value", Lines: 3},
	"roots": {Label: "Roots (optional)", Help: "Built-ins read only beneath these.",
		Hint: "One name=/absolute/path per line.", KeyLabel: "Name", ValLabel: "Path", Lines: 3},
	"interpreters": {Label: "Interpreters (optional)", Help: "Each line replaces a type's default interpreter.",
		Hint: "One type=/absolute/path per line.", KeyLabel: "Type", ValLabel: "Path", Lines: 2},
	"secrets": {Label: "Secrets", Help: "Scripts get each one as `AIRLOCK_SECRET_NAME`. Setting a name that exists replaces its value; others are left alone.",
		Hint: "One NAME=value per line.", KeyLabel: "Name", ValLabel: "Value", Lines: 3, Secret: true},
}

type kvRow struct{ Key, Val string }

// kvView is one kvfield on a page.
type kvView struct {
	kvSpec
	Name, ID string
	Text     string
	// Mode is "text" or "rows": what shows first.
	Mode string
	Rows []kvRow
	// Extra is added to the hint, such as the script types.
	Extra string
}

// newKV is the field for list name holding text, shown in mode.
func newKV(name, text, mode string) kvView {
	v := kvView{kvSpec: kvSpecs[name], Name: name, ID: "kv-" + name, Text: text, Mode: mode}
	if v.Mode != "rows" {
		v.Mode = "text"
	}
	for line := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, val, _ := strings.Cut(line, "=")
		row := kvRow{Key: strings.TrimSpace(k), Val: strings.TrimSpace(val)}
		if v.Secret {
			row.Val = ""
		}
		v.Rows = append(v.Rows, row)
	}
	if v.Secret {
		// Names only, for the owner to type the values again.
		var b strings.Builder
		for _, r := range v.Rows {
			b.WriteString(r.Key + "=\n")
		}
		v.Text = b.String()
	}
	return v
}

// readKV reads a kvfield as text, whichever way it was sent, so one parser
// (parsePairs) reads both. Rows become lines; a row with neither a name
// nor a value is dropped.
func readKV(form url.Values, name string) (text, mode string) {
	if form.Get(name+"_mode") != "rows" {
		return form.Get(name), "text"
	}
	keys, vals := form[name+"_key"], form[name+"_val"]
	var b strings.Builder
	for i, k := range keys {
		var v string
		if i < len(vals) {
			v = vals[i]
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch {
		case k == "" && v == "":
			continue
		case strings.Contains(k, "="):
			// No name holds "="; keep the row a mistake parsePairs reports.
			k = ""
		}
		b.WriteString(k + "=" + v + "\n")
	}
	return b.String(), "rows"
}
