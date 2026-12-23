package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/builtin"
	"github.com/jlrickert/airlock/internal/owner"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

type rekeyData struct {
	HostKey, Fingerprint string
}

type toolLink struct {
	Name    string
	Builtin bool
	Writes  bool
	Tags    []string
}

type connData struct {
	// Tab is the open tab: overview, settings, tools or activity.
	Tab  string
	Tabs []tabItem
	// Activity is the connection's recent audit records, newest first,
	// on the activity tab; Live says the gateway keeps recent records.
	Activity    []auditRow
	Live        bool
	Conn        store.Connection
	Fingerprint string
	Blocked     *store.Breaker
	Form        connForm
	Tools       []toolLink
	// ToolList is the Tools tab: the tools, filtered.
	ToolList filterView
	CanTest  bool
	CanRun   bool
	// Report or TestError is the result of a test just run.
	Report    *wire.TestReport
	TestError string
	// Rekey is a fetched host key waiting for confirmation.
	Rekey *rekeyData
	// Problem is why an action on the connection failed.
	Problem string
	// Secrets are the connection's secret names; Sealed says the vault
	// is sealed, so none can be set. SecretForm reopens a refused dialog.
	Secrets    []secretRow
	Sealed     bool
	SecretForm secretForm
	// SettingsView is the Settings tab's view, "form" or "json", with its
	// tabs; JSON is the JSON view's text and JSONProblems why it was
	// refused.
	// Edit is the Overview dialog open with the page: a part of
	// editParts, after a refusal or from ?edit= without script.
	Edit         string
	SettingsView string
	SettingsTabs []tabItem
	JSON         string
	JSONProblems []string
}

// Services are the connection's tunnel services, for the overview.
func (d connData) Services() []serviceRow { return serviceRows(d.Conn.Services) }

// offers lists the tools the connection offers, as the gateway's catalog
// does: every script that is not a stream script, and built-ins only with
// roots and a runner. Which of them an agent may call is its token's
// business.
func (s *Server) offers(c store.Connection) ([]toolLink, error) {
	cur, err := s.cfg.Owner.Store.CurrentScripts()
	if err != nil {
		return nil, err
	}
	var out []toolLink
	for n, v := range cur {
		if !v.Definition.Stream {
			out = append(out, toolLink{Name: n, Tags: v.Definition.ToolTags(), Writes: v.Definition.Writes})
		}
	}
	if len(c.Roots) > 0 && c.RunnerMode != store.RunnerNone {
		for _, n := range builtin.Names() {
			out = append(out, toolLink{Name: n, Builtin: true, Tags: builtin.Tags()})
		}
	}
	slices.SortFunc(out, func(a, b toolLink) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// connectionData is a connection's page, with its form filled from what
// is saved.
func (s *Server) connectionData(c store.Connection) (connData, error) {
	d := connData{Conn: c, Fingerprint: owner.Fingerprint(c.HostKey), Form: formOf(c),
		CanTest: s.cfg.Owner.Transport != nil, CanRun: s.cfg.Tools != nil, Secrets: secretRows(c), Sealed: s.sealed(),
		SecretForm: secretForm{KV: newKV("secrets", "", "rows")}}
	blocked, err := s.blocks()
	if err != nil {
		return d, err
	}
	if b, ok := blocked[c.Name]; ok {
		d.Blocked = &b
	}
	if d.Tools, err = s.offers(c); err != nil {
		return d, err
	}
	if err := s.fillChoices(&d.Form); err != nil {
		return d, err
	}
	return d, nil
}

// connActivityRows is how many records the activity tab shows.
const connActivityRows = 50

// connTab is the tab a request belongs on: the tab's own address, or the
// tab that holds the form a POST came from. It reads the route matched,
// not the path, so no connection name can pass for a tab.
func connTab(r *http.Request) string {
	if _, p, _ := strings.Cut(r.Pattern, " "); strings.HasPrefix(p, "/connections/{name}/secrets") {
		return secretTab(r)
	}
	return connTabs.of(r)
}

// connTabs are a connection's tabs. A POST to the connection itself or
// to uninstall comes from Settings.
var connTabs = tabSet{Base: "/connections/{name}", Tabs: []tabDef{
	{"overview", "Overview"}, {"settings", "Settings"}, {"tools", "Tools"}, {"activity", "Activity"},
}, Post: map[string]string{"": "settings", "uninstall": "settings"}}

// connSettingsTabs are the views of a connection's Settings tab.
var connSettingsTabs = tabSet{Base: "/connections/{name}/settings", Tabs: []tabDef{{"form", "Form"}, {"json", "JSON"}}}

func (s *Server) showConnection(w http.ResponseWriter, r *http.Request, d connData, code int) {
	d.Tab = connTab(r)
	d.Tabs = connTabs.items(d.Conn.Name, d.Tab, func(key string, t *tabItem) bool {
		switch {
		case key == "overview" && d.Blocked != nil:
			t.State = "blocked"
		case key == "tools":
			t.Count = len(d.Tools)
		}
		return true
	})
	d.Live = s.cfg.Records != nil
	if d.Tab == "settings" {
		d.SettingsView = connSettingsTabs.of(r)
		d.SettingsTabs = connSettingsTabs.items(d.Conn.Name, d.SettingsView, nil)
		if d.JSON == "" {
			d.JSON = jsonOf(d.Conn)
		}
	}
	if d.Tab == "tools" {
		all, err := s.allTools()
		if err != nil {
			s.fail(w, r, err)
			return
		}
		offered := map[string]bool{}
		for _, t := range d.Tools {
			offered[t.Name] = true
		}
		all = slices.DeleteFunc(all, func(t toolRow) bool { return !offered[t.Name] })
		d.ToolList = filterTools(filterView{Base: connTabs.url(d.Conn.Name, "tools"), Swap: "tools", Kinds: toolKinds}, all, r.URL.Query())
		if d.CanRun {
			for i, t := range d.ToolList.Rows {
				d.ToolList.Rows[i].Run = "/run/" + url.PathEscape(t.Name) + "?connection=" + url.QueryEscape(d.Conn.Name)
			}
		}
	}
	if d.Tab == "activity" && d.Live {
		recs, _ := s.cfg.Records.Read(0, audit.Filter{Connection: d.Conn.Name}, connActivityRows)
		d.Activity = auditRowsOf(recs)
	}
	s.show(w, r, "connection", d.Conn.Name, "/connections", d, code)
}

// loadConnection is the page of the connection in the address, or false
// after answering for a missing one.
func (s *Server) loadConnection(w http.ResponseWriter, r *http.Request) (connData, bool) {
	c, err := s.cfg.Owner.Store.GetConnection(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return connData{}, false
	}
	d, err := s.connectionData(c)
	if err != nil {
		s.fail(w, r, err)
		return connData{}, false
	}
	return d, true
}

func (s *Server) connectionPage(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.loadConnection(w, r); ok {
		if part := r.URL.Query().Get("edit"); editParts[part].apply != nil && connTab(r) == "overview" {
			d.Edit = part
		}
		s.showConnection(w, r, d, http.StatusOK)
	}
}

func (s *Server) updateConnection(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	in, f, problems := connFromForm(r)
	if in.AllowShell && !d.Conn.AllowShell && !s.freshFor(w, r) {
		return
	}
	refuse := func(code int, problems []string) {
		f.Name, f.Problems = d.Conn.Name, problems
		if err := s.fillChoices(&f); err != nil {
			s.fail(w, r, err)
			return
		}
		d.Form = f
		s.showConnection(w, r, d, code)
	}
	if problems != nil {
		refuse(http.StatusUnprocessableEntity, problems)
		return
	}
	_, err := s.cfg.Owner.UpdateConnection(who(r), d.Conn.Name, func(c *store.Connection) error {
		c.Description, c.Host, c.Port, c.User, c.Credential = in.Description, in.Host, in.Port, in.User, in.Credential
		c.RunnerMode, c.Tags, c.Vars = in.RunnerMode, in.Tags, in.Vars
		c.Roots, c.Interpreters, c.TunnelPorts = in.Roots, in.Interpreters, in.TunnelPorts
		c.Services = in.Services
		c.AllowShell = in.AllowShell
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
	redirectNotice(w, r, connTabs.url(d.Conn.Name, "settings"), "connection-saved")
}

// actionError shows why an action on the server failed, or false for an
// error only the log may have.
func (s *Server) actionError(r *http.Request, err error, what string) string {
	if msg, _, ok := userError(err); ok {
		return upperFirst(msg) + "."
	}
	s.cfg.Log.Error("web: "+what+" failed", "path", r.URL.Path, "err", err)
	return upperFirst(what) + " failed. The gateway's log has the details."
}

func (s *Server) testConnection(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	rep, err := s.cfg.Owner.TestConnection(r.Context(), who(r), d.Conn.Name)
	// The test may have learned the architecture or blocked the
	// connection.
	if c, gerr := s.cfg.Owner.Store.GetConnection(d.Conn.Name); gerr == nil {
		if nd, derr := s.connectionData(c); derr == nil {
			d = nd
		}
	}
	if err != nil {
		d.TestError = s.actionError(r, err, "the test")
	} else {
		d.Report = &rep
	}
	s.showConnection(w, r, d, http.StatusOK)
}

func (s *Server) uninstallConnection(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	if err := s.cfg.Owner.UninstallRunner(r.Context(), who(r), d.Conn.Name); err != nil {
		d.Problem = s.actionError(r, err, "removing the runner")
		s.showConnection(w, r, d, http.StatusOK)
		return
	}
	redirectNotice(w, r, connTabs.url(d.Conn.Name, "settings"), "runner-removed")
}

func (s *Server) unblockConnection(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if _, err := s.cfg.Owner.ResetBreaker(who(r), name); err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, connTabs.url(name, "overview"), "connection-unblocked")
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.cfg.Owner.DeleteConnection(who(r), name)
	if errors.Is(err, store.ErrInUse) {
		// Database servers are on it.
		if d, ok := s.loadConnection(w, r); ok {
			d.Problem = s.actionError(r, err, "deleting the connection")
			s.showConnection(w, r, d, http.StatusConflict)
		}
		return
	}
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, "/connections", "connection-deleted")
}

// rekeyConnection reads the server's host key again and asks the owner to
// confirm it.
func (s *Server) rekeyConnection(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadConnection(w, r)
	if !ok {
		return
	}
	key, fp, err := s.readHostKey(r.Context(), d.Conn.Host, d.Conn.Port)
	if err != nil {
		d.Problem = upperFirst(err.Error()) + "."
		s.showConnection(w, r, d, http.StatusOK)
		return
	}
	d.Rekey = &rekeyData{HostKey: key, Fingerprint: fp}
	s.showConnection(w, r, d, http.StatusOK)
}

// pinHostKey pins the key the owner confirmed.
func (s *Server) pinHostKey(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	err := s.cfg.Owner.PinHostKey(who(r), name, r.PostFormValue("host_key"))
	if owner.Code(err) == wire.CodeBadRequest {
		d, ok := s.loadConnection(w, r)
		if ok {
			d.Problem = "That is not a host key. Read it from the server again."
			s.showConnection(w, r, d, http.StatusUnprocessableEntity)
		}
		return
	}
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, connTabs.url(name, "overview"), "host-key-pinned")
}
