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
//	{{template "section" (section "about" "SSH key" "credential-about" . (help "What it is.") stack)}}
//
// An option a block does not take, or a missing part, is an error when the
// page renders, so a page test catches it. Handlers build the same values
// in Go where the parts come from the request, such as a form's fields
// with what was typed and what is wrong with it.

// PageHead is the top of a page: crumbs, the title with its "?", a line
// of intro, the page's own actions, its tabs, and the view's flashes, in
// that order on every page.
type PageHead struct {
	View   view
	Title  string
	Mono   bool
	Crumbs []Crumb
	Help   Help
	Intro  string
	// Actions is the define that holds the page's buttons, with its data.
	Actions     string
	ActionsData any
	Tabs        TabBar
}

// option is one choice of a select or a set of radios. A radio may also
// have Small words after its label, a Help, a Hint under it, and a Body:
// the define, rendered with Data, of the fields that go with it.
type option struct {
	Value, Label string
	Selected     bool
	Small, Hint  string
	Help         Help
	Body         string
	Data         any
}

// TabBar is the tabs of a page split over several addresses, or of a part
// of one; Label names it for a screen reader.
type TabBar struct {
	Label string
	Items []tabItem
}

// Crumb is one link back up from a page; Mono shows a name as code.
type Crumb struct {
	URL, Title string
	Mono       bool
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
	// Live announces the count when it changes, as a filter narrows a list.
	Live bool
	// Class is more classes, for a card laid out its own way. Status
	// makes its body a live region, for a result that replaces it.
	Class  string
	Status bool
	// OnChange posts the form the section is in as any of its fields
	// changes, and puts the answer in the element with its Target id.
	OnChange *Validate
	// Wide spans the whole row of a unit grid; Stack and StackWide space
	// the body's parts.
	Wide, Stack, StackWide bool
	Body                   string
	Data                   any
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

// Activity is a table of audit records, newest first. Without is the
// column the page already names, actor or connection. Watch is the
// address a live table asks for newer records at, first row up.
type Activity struct {
	Live    bool
	Rows    []auditRow
	Empty   string
	Without string
	Watch   string
}

// Cols is how many columns the table has.
func (a Activity) Cols() int {
	if a.Without != "" {
		return 6
	}
	return 7
}

// Toggle is a switch: its state, and the one button that flips it by
// posting Name as switch to Action. What names it for a screen reader.
type Toggle struct {
	CSRF, Action, Name, What string
	On                       bool
}

// Facts is a map shown as NAME and value, sorted by name, or Empty as a
// line when it has none.
type Facts struct {
	Pairs map[string]string
	Empty string
}

// Tri is a — / Allow / Deny choice for one name or tag, posted as Name.
type Tri struct{ Name, Label, State, Allow, Deny string }

// Col is one column heading of a Table.
type Col struct {
	Title string
	Num   bool
}

// Badge is a short state, such as ok or blocked; Class colors it. One
// with an ID is live: a script changes it, and a screen reader hears it.
type Badge struct{ Class, Text, ID string }

// Confirm is a dialog that asks before a change: a title, a line or a
// define of explanation, and Submit and Cancel. Without script it stays
// closed and its opener does nothing, so a page offers the change some
// other way or not at all.
type Confirm struct {
	CSRF, ID, Title, Action, Submit string
	// Danger colors the submit button; Wide gives room for a form. Get
	// sends the form as a GET, which needs no CSRF token; Open shows the
	// dialog as the page loads, such as to show what was wrong with it.
	Danger, Wide, Get, Open bool
	Text                    string
	Body                    string
	Data                    any
	Hidden                  []hiddenField
	// Errors are why the form was refused, shown above it. NoFill keeps
	// the browser from filling its fields, for secrets.
	Errors []string
	NoFill bool
	// Back is where Cancel goes without script, for a dialog that opens
	// without script, by the page's address.
	Back string
}

type hiddenField struct{ Name, Value string }

// Field is one form field: an input (Type text by default), a textarea
// (Rows), a select (Options, Kind select), a checkbox (Kind check) or a
// set of radios (Kind radios).
type Field struct {
	Kind                                         string
	Name, Label, ID, Type, Value                 string
	Hint, Error, Small                           string
	Help                                         Help
	Autocomplete, InputMode, Capitalize, Pattern string
	Placeholder, Accept                          string
	// Blank is the label of a first choice of a select with no value,
	// such as Any.
	Blank                                            string
	MinLength, MaxLength, Rows                       int
	Required, Autofocus, Prose, LabelHidden, Checked bool
	// Mono shows the label as code, for a name; Badge is a state after
	// it, such as required.
	Mono  bool
	Badge *Badge
	// Min and Max bound a number.
	Min, Max string
	Options  []option
	// Source is a textarea of code. Validate checks it as it is typed.
	Source   bool
	Validate *Validate
	// Suggest offers values to choose from, or type another.
	Suggest *Suggest
}

// Suggest is where a field's suggestions come from: URL answers with the
// options for what the field From, by its element ID, holds.
type Suggest struct{ URL, From string }

// Validate is where a field is checked as it is typed: URL answers with
// markup for the element Target.
type Validate struct{ URL, Target string }

// Field kinds.
const (
	kindInput  = ""
	kindSelect = "select"
	kindCheck  = "check"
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
	if f.Error != "" {
		ids = append(ids, f.FieldID()+"-error")
	}
	if f.Validate != nil {
		ids = append(ids, f.Validate.Target)
	}
	return strings.Join(ids, " ")
}

// tagField is a tags field: the tags in use to tick, and a field for new
// ones.
type tagField struct {
	Pick        tagPick
	Label, Hint string
}

// tagLinks is a list of tags, each linking to Base filtered by it.
type tagLinks struct {
	Tags        []string
	Base, Title string
}

// kvRowArg is one row of a kvfield.
type kvRowArg struct {
	F        kvView
	Key, Val string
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
	if id == "" || action == "" || (csrf == "" && !c.Get) {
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

func newActivity(live bool, rows []auditRow, empty string, opts ...opt) (Activity, error) {
	a := Activity{Live: live, Rows: rows, Empty: empty}
	err := apply(&a, "activity", opts)
	if a.Without != "" && a.Without != "actor" && a.Without != "connection" {
		err = fmt.Errorf("activity: no column %s", a.Without)
	}
	return a, err
}

func newChoice(value, label string, opts ...opt) (option, error) {
	o := option{Value: value, Label: label}
	err := apply(&o, "choice", opts)
	if o.Help.Text != "" && o.Help.Label == "" {
		o.Help.Label = "About " + strings.ToLower(label)
	}
	return o, err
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
	"toggle": func(csrf, action, name, what string, on bool) Toggle {
		return Toggle{CSRF: csrf, Action: action, Name: name, What: what, On: on}
	},
	"activity": newActivity,
	"field": func(name, label string, opts ...opt) (Field, error) {
		return newField(kindInput, name, label, opts...)
	},
	"checkbox": func(name, label string, opts ...opt) (Field, error) {
		return newField(kindCheck, name, label, opts...)
	},
	"selectbox": func(name, label string, options []option, opts ...opt) (Field, error) {
		f, err := newField(kindSelect, name, label, opts...)
		f.Options = options
		return f, err
	},
	"radios": func(name, label string, options []option, opts ...opt) (Field, error) {
		f, err := newField(kindRadios, name, label, opts...)
		f.Options = options
		return f, err
	},
	"tagfield": func(p tagPick, label, hint string) tagField { return tagField{p, label, hint} },
	"tagchips": func(tags []string, base, title string) tagLinks { return tagLinks{tags, base, title} },
	"kvrow":    func(f kvView, key, val string) kvRowArg { return kvRowArg{f, key, val} },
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
	"tabbar": func(label string, items []tabItem) TabBar { return TabBar{Label: label, Items: items} },
	"crumb":  func(url, title string) Crumb { return Crumb{URL: url, Title: title} },
	// crumbcode is a crumb named by a name, such as a script's.
	"crumbcode": func(url, name string) Crumb { return Crumb{URL: url, Title: name, Mono: true} },
	"optionsOf": optionsOf,
	"choice":    newChoice,
	"choices":   func(cs ...option) []option { return cs },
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
			case *option:
				b.Help = h
			default:
				return false
			}
			return true
		}}, nil
	},
	// Page head options.
	"mono": func() opt {
		return opt{"mono", func(b any) bool {
			switch b := b.(type) {
			case *PageHead:
				b.Mono = true
			case *Field:
				b.Mono = true
			default:
				return false
			}
			return true
		}}
	},
	"crumbs": func(cs ...Crumb) opt {
		return opt{"crumbs", func(b any) bool { h, ok := b.(*PageHead); ok = ok && keep(&h.Crumbs, cs); return ok }}
	},
	"intro": func(text string) opt {
		return opt{"intro", func(b any) bool { h, ok := b.(*PageHead); ok = ok && keep(&h.Intro, text); return ok }}
	},
	"actions": func(name string, data any) opt {
		return opt{"actions", func(b any) bool {
			h, ok := b.(*PageHead)
			if ok {
				h.Actions, h.ActionsData = name, data
			}
			return ok
		}}
	},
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
		return opt{"badge", func(b any) bool { s, ok := b.(*Section); ok = ok && keep(&s.Badge, &Badge{class, text, ""}); return ok }}
	},
	"livebadge": func(id, class, text string) opt {
		return opt{"livebadge", func(b any) bool { s, ok := b.(*Section); ok = ok && keep(&s.Badge, &Badge{class, text, id}); return ok }}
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
	"onchange": func(url, target string) opt {
		return opt{"onchange", func(b any) bool {
			s, ok := b.(*Section)
			ok = ok && keep(&s.OnChange, &Validate{url, target})
			return ok
		}}
	},
	"tri":   func(name, label, state string, p pick) Tri { return Tri{name, label, state, p.Allow(), p.Deny()} },
	"facts": func(pairs map[string]string, empty string) Facts { return Facts{pairs, empty} },
	"status": func() opt {
		return opt{"status", func(b any) bool { s, ok := b.(*Section); ok = ok && set(&s.Status); return ok }}
	},
	"nofill": func() opt {
		return opt{"nofill", func(b any) bool { c, ok := b.(*Confirm); ok = ok && set(&c.NoFill); return ok }}
	},
	"class": func(c string) opt {
		return opt{"class", func(b any) bool { s, ok := b.(*Section); ok = ok && keep(&s.Class, c); return ok }}
	},
	"live": func() opt {
		return opt{"live", func(b any) bool { s, ok := b.(*Section); ok = ok && set(&s.Live); return ok }}
	},
	"stack": func() opt {
		return opt{"stack", func(b any) bool { s, ok := b.(*Section); ok = ok && set(&s.Stack); return ok }}
	},
	"stackwide": func() opt {
		return opt{"stackwide", func(b any) bool { s, ok := b.(*Section); ok = ok && set(&s.StackWide); return ok }}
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
	// Activity options.
	"without": func(col string) opt {
		return opt{"without", func(b any) bool { a, ok := b.(*Activity); ok = ok && keep(&a.Without, col); return ok }}
	},
	"watch": func(url string) opt {
		return opt{"watch", func(b any) bool { a, ok := b.(*Activity); ok = ok && keep(&a.Watch, url); return ok }}
	},
	// Confirm options.
	"danger": func() opt {
		return opt{"danger", func(b any) bool { c, ok := b.(*Confirm); ok = ok && set(&c.Danger); return ok }}
	},
	"get": func() opt {
		return opt{"get", func(b any) bool { c, ok := b.(*Confirm); ok = ok && set(&c.Get); return ok }}
	},
	"open": func(on bool) opt {
		return opt{"open", func(b any) bool { c, ok := b.(*Confirm); ok = ok && keep(&c.Open, on); return ok }}
	},
	"errors": func(errs []string) opt {
		return opt{"errors", func(b any) bool { c, ok := b.(*Confirm); ok = ok && keep(&c.Errors, errs); return ok }}
	},
	"back": func(url string) opt {
		return opt{"back", func(b any) bool { c, ok := b.(*Confirm); ok = ok && keep(&c.Back, url); return ok }}
	},
	"text": func(text string) opt {
		return opt{"text", func(b any) bool { c, ok := b.(*Confirm); ok = ok && keep(&c.Text, text); return ok }}
	},
	"body": func(name string, data any) opt {
		return opt{"body", func(b any) bool {
			switch b := b.(type) {
			case *Confirm:
				b.Body, b.Data = name, data
			case *option:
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
			case *option:
				b.Hint = h
			default:
				return false
			}
			return true
		}}
	},
	"error": func(e string) opt { return fieldOpt("error", func(f *Field) { f.Error = e }) },
	"small": func(s string) opt {
		return opt{"small", func(b any) bool {
			switch b := b.(type) {
			case *Field:
				b.Small = s
			case *option:
				b.Small = s
			default:
				return false
			}
			return true
		}}
	},
	"autocomplete": func(a string) opt { return fieldOpt("autocomplete", func(f *Field) { f.Autocomplete = a }) },
	"inputmode":    func(m string) opt { return fieldOpt("inputmode", func(f *Field) { f.InputMode = m }) },
	"capitalize":   func(c string) opt { return fieldOpt("capitalize", func(f *Field) { f.Capitalize = c }) },
	"pattern":      func(p string) opt { return fieldOpt("pattern", func(f *Field) { f.Pattern = p }) },
	"accept":       func(a string) opt { return fieldOpt("accept", func(f *Field) { f.Accept = a }) },
	"blank":        func(l string) opt { return fieldOpt("blank", func(f *Field) { f.Blank = l }) },
	"minlength":    func(n int) opt { return fieldOpt("minlength", func(f *Field) { f.MinLength = n }) },
	"maxlength":    func(n int) opt { return fieldOpt("maxlength", func(f *Field) { f.MaxLength = n }) },
	"rows":         func(n int) opt { return fieldOpt("rows", func(f *Field) { f.Rows = n }) },
	"required":     func() opt { return fieldOpt("required", func(f *Field) { f.Required = true }) },
	"autofocus":    func() opt { return fieldOpt("autofocus", func(f *Field) { f.Autofocus = true }) },
	"source":       func() opt { return fieldOpt("source", func(f *Field) { f.Source = true }) },
	"validate": func(url, target string) opt {
		return fieldOpt("validate", func(f *Field) { f.Validate = &Validate{url, target} })
	},
	"suggest": func(url, from string) opt {
		return fieldOpt("suggest", func(f *Field) { f.Suggest = &Suggest{url, from} })
	},
	"prose":       func() opt { return fieldOpt("prose", func(f *Field) { f.Prose = true }) },
	"labelhidden": func() opt { return fieldOpt("labelhidden", func(f *Field) { f.LabelHidden = true }) },
	"checked":     func(on bool) opt { return fieldOpt("checked", func(f *Field) { f.Checked = on }) },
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
