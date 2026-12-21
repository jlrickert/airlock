package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"strings"
)

// The building blocks of every page (templates/blocks/*.html) take these
// values. Templates make them with the constructors in uiFuncs: the
// required parts are arguments, the rest are options, such as
//
//	{{template "section" (section "about" "SSH key" "credential-about" . (help "What it is."))}}
//
// An option a block does not take, or a missing part, is an error when the
// page renders, so a page test catches it. Handlers build the same values
// in Go where the parts come from the request, such as a form's fields
// with what was typed and what is wrong with it.

// PageHead is the top of a page: the title with its "?",
// its tabs, and the view's flashes, in
// that order on every page.
type PageHead struct {
	View  view
	Title string
	Help  Help
	Tabs  TabBar
}

// option is one choice of a select or a set of radios. A radio may also
// have Small words after its label, a Help, a Hint under it.
type option struct {
	Value, Label string
	Small, Hint  string
	Help         Help
}

// TabBar is the tabs of a page split over several addresses, or of a part
// of one; Label names it for a screen reader.
type TabBar struct {
	Label string
	Items []tabItem
}

// Help is a "?" button and what it explains. ID makes the popover's id;
// Label is what the button opens, such as "About tokens".
type Help struct{ ID, Label, Text string }

// Section is a titled card of a page. Body is the define that holds its
// content, rendered with Data.
type Section struct {
	ID, Title string
	Help      Help
	// Count is a badge after the title, such as 3 or "3 of 5"; Badge a
	// state, such as live.
	Count any
	Badge *Badge
	// Wide spans the whole row of a unit grid.
	Wide bool
	Body string
	Data any
}

// HasCount reports whether the section shows a count, zero too.
func (s Section) HasCount() bool { return s.Count != nil }

// Table is a data table: a header of Cols, then one row per item of Rows,
// each drawn by the define Row. With no rows it is Empty instead, as a
// line. A column is its heading; "Took:num" right-aligns it as a number,
// and "" is a column of buttons, named only for a screen reader.
type Table struct {
	Row   string
	Rows  any
	Cols  []Col
	Empty string
	// Ctx is what every row needs besides its item, such as the CSRF
	// token; with it the row define gets a TableRow.
	Ctx    any
	HasCtx bool
}

// TableRow is one item of a table with a Ctx, as its row define gets it.
type TableRow struct{ It, Ctx any }

// Col is one column heading of a Table.
type Col struct {
	Title string
	Num   bool
}

// Badge is a short state, such as ok or blocked; Class colors it.
type Badge struct{ Class, Text string }

// Confirm is a dialog that asks before a change: a title, a line or a
// define of explanation, and Submit and Cancel. Without script it stays
// closed and its opener does nothing, so a page offers the change some
// other way or not at all.
type Confirm struct {
	CSRF, ID, Title, Action, Submit string
	// Danger colors the submit button; Wide gives room for a form.
	Danger, Wide bool
	Text         string
	Body         string
	Data         any
	Hidden       []hiddenField
}

type hiddenField struct{ Name, Value string }

// Field is one form field: an input (Type text by default) or a
// set of radios (Kind radios).
type Field struct {
	Kind                             string
	Name, Label, ID, Type, Value     string
	Hint                             string
	Help                             Help
	Autocomplete, InputMode, Pattern string
	Placeholder                      string
	MinLength, MaxLength             int
	Required, Autofocus, Prose, Off  bool
	Options                          []option
}

// Field kinds.
const (
	kindInput  = ""
	kindRadios = "radios"
)

// FieldID is the id of the field's control.
func (f Field) FieldID() string {
	if f.ID != "" {
		return f.ID
	}
	return "f-" + f.Name
}

// RadioID is the id of the radio for value v of a set of radios.
func (f Field) RadioID(v string) string {
	p := f.ID
	if p == "" {
		p = f.Name
	}
	if v == "" {
		v = "default"
	}
	return p + "-" + v
}

// Described is the ids the control's aria-describedby names.
func (f Field) Described() string {
	var ids []string
	if f.Hint != "" {
		ids = append(ids, f.FieldID()+"-hint")
	}
	return strings.Join(ids, " ")
}

// opt is an option of a block. It reports whether the block takes it.
type opt struct {
	name string
	set  func(block any) bool
}

func apply(block any, kind string, opts []opt) error {
	for _, o := range opts {
		if !o.set(block) {
			return fmt.Errorf("%s: no option %s", kind, o.name)
		}
	}
	return nil
}

func newPageHead(v view, title string, opts ...opt) (PageHead, error) {
	h := PageHead{View: v, Title: title}
	err := apply(&h, "pagehead", opts)
	if h.Help.Text != "" {
		h.Help.ID = "page"
		if h.Help.Label == "" {
			h.Help.Label = "About " + strings.ToLower(title)
		}
	}
	return h, err
}

func newSection(id, title, body string, data any, opts ...opt) (Section, error) {
	if id == "" || body == "" {
		return Section{}, errors.New("section: needs an id and a body")
	}
	s := Section{ID: id, Title: title, Body: body, Data: data}
	err := apply(&s, "section", opts)
	if s.Help.Text != "" {
		s.Help.ID = id
		if s.Help.Label == "" {
			s.Help.Label = "About " + strings.ToLower(title)
		}
	}
	return s, err
}

func newConfirm(csrf, id, title, action, submit string, opts ...opt) (Confirm, error) {
	c := Confirm{CSRF: csrf, ID: id, Title: title, Action: action, Submit: submit}
	if err := apply(&c, "confirm", opts); err != nil {
		return c, err
	}
	if id == "" || action == "" || (csrf == "") {
		return c, errors.New("confirm: needs an id, an action, and the CSRF token to post")
	}
	return c, nil
}

func newTable(row string, rows any, opts ...opt) (Table, error) {
	if row == "" {
		return Table{}, errors.New("table: needs a row define")
	}
	t := Table{Row: row, Rows: rows}
	err := apply(&t, "table", opts)
	if err == nil && len(t.Cols) == 0 {
		err = errors.New("table: needs its cols")
	}
	return t, err
}

func newField(kind, name, label string, opts ...opt) (Field, error) {
	if name == "" {
		return Field{}, errors.New("field: needs a name")
	}
	f := Field{Kind: kind, Name: name, Label: label}
	err := apply(&f, "field", opts)
	if f.Help.Text != "" {
		f.Help.ID = f.FieldID()
		if f.Help.Label == "" {
			f.Help.Label = "About " + label
		}
	}
	return f, err
}

// fieldOpt is an option only fields take.
func fieldOpt(name string, set func(*Field)) opt {
	return opt{name, func(b any) bool {
		f, ok := b.(*Field)
		if ok {
			set(f)
		}
		return ok
	}}
}

// uiFuncs are the constructors and options templates build blocks with.
var uiFuncs = template.FuncMap{
	"pagehead": newPageHead,
	"section":  newSection,
	"confirm":  newConfirm,
	"table":    newTable,
	"field": func(name, label string, opts ...opt) (Field, error) {
		return newField(kindInput, name, label, opts...)
	},
	"radios": func(name, label string, options []option, opts ...opt) (Field, error) {
		f, err := newField(kindRadios, name, label, opts...)
		f.Options = options
		return f, err
	},
	// optIf is the option o when cond is true as a template sees it
	// (not empty), and an option that changes nothing
	// otherwise, for an option that depends on the data.
	"optIf": func(cond any, o opt) opt {
		if on, _ := template.IsTrue(cond); on {
			return o
		}
		return opt{o.name, func(any) bool { return true }}
	},
	"helpOf": func(id, label, text string) Help { return Help{ID: id, Label: label, Text: text} },
	// row is an item with what it needs besides, as a table's row define
	// gets it, for the same define used outside a table.
	"row": func(it, ctx any) TableRow { return TableRow{it, ctx} },

	// help is the "?" of a page head, a section or a field: help TEXT,
	// or help LABEL TEXT where "About " and the title is not the words.
	"help": func(args ...string) (opt, error) {
		var h Help
		switch len(args) {
		case 1:
			h.Text = args[0]
		case 2:
			h.Label, h.Text = args[0], args[1]
		default:
			return opt{}, errors.New("help: give the text, or a label and the text")
		}
		return opt{"help", func(b any) bool {
			switch b := b.(type) {
			case *PageHead:
				b.Help = h
			case *Section:
				b.Help = h
			case *Field:
				b.Help = h
			default:
				return false
			}
			return true
		}}, nil
	},
	// Page head options.
	"tabs": func(label string, items []tabItem) opt {
		return opt{"tabs", func(b any) bool {
			h, ok := b.(*PageHead)
			if ok {
				h.Tabs = TabBar{Label: label, Items: items}
			}
			return ok
		}}
	},
	// Section options.
	"count": func(n any) opt {
		return opt{"count", func(b any) bool { s, ok := b.(*Section); ok = ok && keep(&s.Count, n); return ok }}
	},
	"badge": func(class, text string) opt {
		return opt{"badge", func(b any) bool { s, ok := b.(*Section); ok = ok && keep(&s.Badge, &Badge{class, text}); return ok }}
	},
	"wide": func() opt {
		return opt{"wide", func(b any) bool {
			switch b := b.(type) {
			case *Section:
				b.Wide = true
			case *Confirm:
				b.Wide = true
			default:
				return false
			}
			return true
		}}
	},
	// Table options.
	"cols": func(titles ...string) opt {
		cols := make([]Col, len(titles))
		for i, c := range titles {
			title, num := strings.CutSuffix(c, ":num")
			cols[i] = Col{Title: title, Num: num}
		}
		return opt{"cols", func(b any) bool { t, ok := b.(*Table); ok = ok && keep(&t.Cols, cols); return ok }}
	},
	"empty": func(text string) opt {
		return opt{"empty", func(b any) bool { t, ok := b.(*Table); ok = ok && keep(&t.Empty, text); return ok }}
	},
	"ctx": func(ctx any) opt {
		return opt{"ctx", func(b any) bool {
			t, ok := b.(*Table)
			if ok {
				t.Ctx, t.HasCtx = ctx, true
			}
			return ok
		}}
	},
	// Confirm options.
	"danger": func() opt {
		return opt{"danger", func(b any) bool { c, ok := b.(*Confirm); ok = ok && set(&c.Danger); return ok }}
	},
	"text": func(text string) opt {
		return opt{"text", func(b any) bool { c, ok := b.(*Confirm); ok = ok && keep(&c.Text, text); return ok }}
	},
	"body": func(name string, data any) opt {
		return opt{"body", func(b any) bool {
			switch b := b.(type) {
			case *Confirm:
				b.Body, b.Data = name, data
			default:
				return false
			}
			return true
		}}
	},
	"hidden": func(name, value string) opt {
		return opt{"hidden", func(b any) bool {
			c, ok := b.(*Confirm)
			if ok {
				c.Hidden = append(c.Hidden, hiddenField{name, value})
			}
			return ok
		}}
	},
	// Field options.
	"id":    func(id string) opt { return fieldOpt("id", func(f *Field) { f.ID = id }) },
	"type":  func(t string) opt { return fieldOpt("type", func(f *Field) { f.Type = t }) },
	"value": func(v string) opt { return fieldOpt("value", func(f *Field) { f.Value = v }) },
	"hint": func(h string) opt {
		return opt{"hint", func(b any) bool {
			switch b := b.(type) {
			case *Field:
				b.Hint = h
			default:
				return false
			}
			return true
		}}
	},
	"autocomplete": func(a string) opt { return fieldOpt("autocomplete", func(f *Field) { f.Autocomplete = a }) },
	"inputmode":    func(m string) opt { return fieldOpt("inputmode", func(f *Field) { f.InputMode = m }) },
	"pattern":      func(p string) opt { return fieldOpt("pattern", func(f *Field) { f.Pattern = p }) },
	"minlength":    func(n int) opt { return fieldOpt("minlength", func(f *Field) { f.MinLength = n }) },
	"maxlength":    func(n int) opt { return fieldOpt("maxlength", func(f *Field) { f.MaxLength = n }) },
	"required":     func() opt { return fieldOpt("required", func(f *Field) { f.Required = true }) },
	"autofocus":    func() opt { return fieldOpt("autofocus", func(f *Field) { f.Autofocus = true }) },
	"prose":        func() opt { return fieldOpt("prose", func(f *Field) { f.Prose = true }) },
	"selected": func(v string) opt {
		return fieldOpt("selected", func(f *Field) { f.Value = v })
	},
}

// set turns a flag on; keep sets a value. Both answer true, so an option
// reads as one expression.
func set(b *bool) bool { *b = true; return true }

func keep[T any](p *T, v T) bool { *p = v; return true }

// partFunc renders the define called name of a page's set with data, for a
// block to put in its body. It is only ever used in element content, where
// the define's own escaping already holds.
func partFunc(t *template.Template) func(name string, data any) (template.HTML, error) {
	return func(name string, data any) (template.HTML, error) {
		if name == "" {
			return "", nil
		}
		var buf bytes.Buffer
		if err := t.ExecuteTemplate(&buf, name, data); err != nil {
			return "", err
		}
		return template.HTML(buf.String()), nil // #nosec G203 -- output of html/template, escaped for element content
	}
}
