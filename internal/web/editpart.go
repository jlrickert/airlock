package web

import (
	"net/http"

	"github.com/jlrickert/airlock/internal/store"
)

// editPart is one part of a connection the Overview edits in its own
// dialog: its section's id, the dialog's title (the name follows it), what
// its Edit buttons name, the define of its fields, and the fields it sets.
type editPart struct {
	id, title, label, body string
	apply                  func(c *store.Connection, in store.Connection)
}

var editParts = map[string]editPart{
	"account": {"account", "Account of", "the account", "conn-account-fields", func(c *store.Connection, in store.Connection) {
		c.Description, c.Host, c.Port, c.User, c.Credential = in.Description, in.Host, in.Port, in.User, in.Credential
	}},
	"runner": {"runner", "Runner on", "the runner", "conn-runner-fields", func(c *store.Connection, in store.Connection) { c.RunnerMode = in.RunnerMode }},
	"tags":   {"tags", "Tags of", "tags", "conn-tags-field", func(c *store.Connection, in store.Connection) { c.Tags = in.Tags }},
	"vars":   {"vars", "Variables of", "variables", "conn-vars-field", func(c *store.Connection, in store.Connection) { c.Vars = in.Vars }},
	"roots": {"roots", "Roots and interpreters of", "roots and interpreters", "conn-roots-fields", func(c *store.Connection, in store.Connection) {
		c.Roots, c.Interpreters = in.Roots, in.Interpreters
	}},
	"tunnels": {"tunnels", "Tunnels to", "tunnels", "conn-tunnel-fields", func(c *store.Connection, in store.Connection) {
		c.TunnelPorts, c.Services = in.TunnelPorts, in.Services
	}},
	"shells": {"shells", "Shells on", "shells", "conn-shell-field", func(c *store.Connection, in store.Connection) { c.AllowShell = in.AllowShell }},
}

// editOrder is the parts in the order of the Overview.
var editOrder = []string{"account", "runner", "tags", "vars", "roots", "tunnels", "shells"}

// editDialog is one of the Overview's Edit dialogs, for connection Conn.
type editDialog struct {
	Conn, Part, Title, Label, Body string
}

// EditPart is the dialog that edits part.
func (d connData) EditPart(part string) editDialog {
	p := editParts[part]
	return editDialog{Conn: d.Conn.Name, Part: part, Title: p.title + " " + d.Conn.Name, Label: p.label, Body: p.body}
}

// EditDialogs are the Overview's dialogs, one part each.
func (d connData) EditDialogs() []editDialog {
	out := make([]editDialog, len(editOrder))
	for i, p := range editOrder {
		out[i] = d.EditPart(p)
	}
	return out
}

// editPart saves one part of a connection from its Overview dialog. A
// refusal shows the Overview again with that dialog open.
func (s *Server) editConnectionPart(w http.ResponseWriter, r *http.Request) {
	part := r.PathValue("part")
	ep, ok := editParts[part]
	if !ok {
		s.notFound(w, r)
		return
	}
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	in, f, problems := connFromForm(r)
	if part == "shells" && in.AllowShell && !d.Conn.AllowShell && !s.freshFor(w, r) {
		return
	}
	refuse := func(code int, problems []string) {
		// Only this part was sent; the other dialogs show what is saved.
		f = mergeForm(formOf(d.Conn), f, part)
		f.Name, f.Problems = d.Conn.Name, problems
		if err := s.fillChoices(&f); err != nil {
			s.fail(w, r, err)
			return
		}
		d.Form, d.Edit = f, part
		s.showConnection(w, r, d, code)
	}
	if problems != nil {
		refuse(http.StatusUnprocessableEntity, problems)
		return
	}
	saved, err := s.cfg.Owner.UpdateConnection(who(r), d.Conn.Name, func(c *store.Connection) error {
		ep.apply(c, in)
		return nil
	})
	if err != nil {
		problems, code, ok := refusal(err, "connection", d.Conn.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		refuse(code, problems)
		return
	}
	redirectNotice(w, r, connTabs.url(saved.Name, "overview")+"#"+ep.id, "connection-saved")
}

// mergeForm is the saved form with one part's fields as they were sent.
func mergeForm(saved, sent connForm, part string) connForm {
	f := saved
	f.Modes = sent.Modes
	switch part {
	case "account":
		f.Description, f.Host, f.Port, f.User, f.Credential = sent.Description, sent.Host, sent.Port, sent.User, sent.Credential
	case "runner":
		f.RunnerMode = sent.RunnerMode
	case "tags":
		f.Tags, f.NewTags = sent.Tags, sent.NewTags
	case "vars":
		f.Vars = sent.Vars
	case "roots":
		f.Roots, f.Interpreters = sent.Roots, sent.Interpreters
	case "tunnels":
		f.TunnelPorts, f.Services = sent.TunnelPorts, sent.Services
	case "shells":
		f.AllowShell = sent.AllowShell
	}
	return f
}
