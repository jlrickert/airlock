package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jlrickert/airlock/internal/audit"

	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// lifetimes are the choices for a token's expiry, by form value.
var lifetimes = []lifetimeChoice{
	{"never", "Never", 0},
	{"1h", "In an hour", time.Hour},
	{"1d", "In a day", 24 * time.Hour},
	{"7d", "In 7 days", 7 * 24 * time.Hour},
	{"30d", "In 30 days", 30 * 24 * time.Hour},
	{"90d", "In 90 days", 90 * 24 * time.Hour},
	{"365d", "In a year", 365 * 24 * time.Hour},
}

type lifetimeChoice struct {
	Value, Label string
	D            time.Duration
}

// keepExpiry is the update form's choice to leave the expiry alone.
const keepExpiry = "keep"

type tokenRow struct {
	store.Token
	Expired bool
	// Used is the token's last use since airlockd started; nil for none.
	Used *store.TokenUse
}

// gatewayPlaceholder stands in for the gateway's address in the commands
// the token pages print, when api.public_url is not set.
const gatewayPlaceholder = "https://GATEWAY"

// tokenHelp is what the token pages need to print commands.
type tokenHelp struct {
	// Gateway is the address agents use, or the placeholder.
	Gateway string
	// Known is false when Gateway is the placeholder.
	Known bool
}

func (s *Server) tokenHelp() tokenHelp {
	if s.cfg.PublicURL == "" {
		return tokenHelp{Gateway: gatewayPlaceholder}
	}
	return tokenHelp{Gateway: s.cfg.PublicURL, Known: true}
}

// tokenUsed is an agent token's last use, or nil.
func (s *Server) tokenUsed(t store.Token) *store.TokenUse {
	if t.Kind != store.TokenAgent {
		return nil
	}
	if u, ok := s.cfg.Owner.Store.TokenUse(t.Name); ok {
		return &u
	}
	return nil
}

func (s *Server) tokensPage(w http.ResponseWriter, r *http.Request) {
	ts, err := s.cfg.Owner.Store.ListTokens()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	now := s.cfg.Now()
	rows := make([]tokenRow, 0, len(ts))
	for _, t := range ts {
		rows = append(rows, tokenRow{Token: t, Expired: t.Expired(now), Used: s.tokenUsed(t)})
	}
	s.show(w, r, "tokens", "Tokens", "/tokens", rows, http.StatusOK)
}

type tokenForm struct {
	New     bool
	Token   store.Token
	Expired bool
	// Conns and Tools are the two choosers; Reach is what they pick now.
	Conns, Tools pick
	Reach        reach
	CIDRs, Rate  string
	TunnelPorts  string
	Services     string
	Shell        bool
	Lifetimes    []option
	Problems     []string
	Used         *store.TokenUse
	Help         tokenHelp
	// Tab is the open tab of a saved token: overview, settings, tools,
	// databases or activity.
	Tab  string
	Tabs []tabItem
	// Resolved is what the token reaches now (the tools tab and the
	// overview's count); ResolveErr says why it could not be listed.
	Resolved   []resolvedTool
	ResolveErr string
	// ToolList is the Tools tab: what it may call now, filtered.
	ToolList filterView
	Targets  []string
	Activity []auditRow
	Live     bool
	// Grants are its database grants and GrantUses what they come to now;
	// GrantForm is a new one. Databases says the gateway has them at all.
	Databases bool
	Grants    []grantRow
	GrantUses []useRow
	GrantForm grantForm
}

// resolvedTool is one row of a token's Tools tab.
type resolvedTool struct {
	Name, Why, Description string
	Builtin, Writes        bool
	Tags                   []chip
	// TagNames are the tool's tags, airlock's own included.
	TagNames []string
	Targets  []string
}

// URL is the tool's own page; run_command has none.
func (t resolvedTool) URL() string {
	switch {
	case t.Why == "shell":
		return ""
	case t.Builtin:
		return "/builtins/" + url.PathEscape(t.Name)
	}
	return "/scripts/" + url.PathEscape(t.Name)
}

// tokenTabs are a saved token's tabs. A POST comes from Settings.
var tokenTabs = tabSet{Base: "/tokens/{name}", Tabs: []tabDef{
	{"overview", "Overview"}, {"settings", "Settings"}, {"tools", "Tools"}, {"databases", "Databases"}, {"activity", "Activity"},
}, Post: map[string]string{"*": "settings"}}

// tokenActivityRows is how many records the activity tab shows.
const tokenActivityRows = 50

// fillToken fills the two choosers from what exists, with the token's
// choices set, and the lifetimes. A name or tag the token has that no
// longer exists is kept, so saving does not drop it unseen.
func (s *Server) fillToken(f *tokenForm, expires string) error {
	t := f.Token
	idx, err := s.tagIndex()
	if err != nil {
		return err
	}
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return err
	}
	tools, err := s.allTools()
	if err != nil {
		return err
	}
	f.Conns = pick{Key: "conn", All: t.Connections.All, AllName: "all_connections", Noun: "connections"}
	f.Tools = pick{Key: "tool", All: t.Tools.All, AllName: "all_tools", Noun: "tools"}
	for _, u := range idx {
		if len(u.Connections) > 0 {
			f.Conns.Tags = append(f.Conns.Tags, pickRow{Value: u.Tag, Count: len(u.Connections), State: stateOf(u.Tag, t.Connections.Tags, t.Connections.DenyTags)})
		}
		if len(u.Tools) > 0 {
			f.Tools.Tags = append(f.Tools.Tags, pickRow{Value: u.Tag, Count: len(u.Tools), Auto: u.Auto, State: stateOf(u.Tag, t.Tools.Tags, t.Tools.DenyTags)})
		}
	}
	for _, c := range conns {
		f.Conns.Names = append(f.Conns.Names, pickRow{Value: c.Name, Description: c.Description, Tags: c.Tags,
			State: stateOf(c.Name, t.Connections.Names, t.Connections.DenyNames)})
	}
	for _, tl := range tools {
		if tl.Stream {
			continue // a stream script is a service, never a tool
		}
		f.Tools.Names = append(f.Tools.Names, pickRow{Value: tl.Name, Description: tl.Description, Tags: tl.Tags,
			Writes: tl.Writes, Builtin: tl.Builtin, State: stateOf(tl.Name, t.Tools.Names, t.Tools.DenyNames)})
	}
	f.Conns.Tags = keepMissing(f.Conns.Tags, t.Connections.Tags, t.Connections.DenyTags, "(no connection has it)")
	f.Conns.Names = keepMissing(f.Conns.Names, t.Connections.Names, t.Connections.DenyNames, "(no such connection)")
	f.Tools.Tags = keepMissing(f.Tools.Tags, t.Tools.Tags, t.Tools.DenyTags, "(no tool has it)")
	f.Tools.Names = keepMissing(f.Tools.Names, t.Tools.Names, t.Tools.DenyNames, "(no such tool)")
	f.Conns.settle()
	f.Tools.settle()
	f.Lifetimes = nil
	if !f.New {
		f.Lifetimes = append(f.Lifetimes, option{Value: keepExpiry, Label: "Keep as it is", Selected: expires == keepExpiry})
	}
	for _, l := range lifetimes {
		f.Lifetimes = append(f.Lifetimes, option{Value: l.Value, Label: l.Label, Selected: l.Value == expires})
	}
	return nil
}

func (s *Server) renderToken(w http.ResponseWriter, r *http.Request, f tokenForm, expires string, code int) {
	if err := s.fillToken(&f, expires); err != nil {
		s.fail(w, r, err)
		return
	}
	title := f.Token.Name
	if f.New {
		title = "New token"
	}
	f.Expired = !f.New && f.Token.Expired(s.cfg.Now())
	f.Help = s.tokenHelp()
	f.Reach = s.reachOf(f.Token)
	if !f.New {
		f.Used = s.tokenUsed(f.Token)
		f.Tab = tokenTabs.of(r)
		if err := s.fillTokenTabs(&f); err != nil {
			s.fail(w, r, err)
			return
		}
		if f.Tab == "tools" {
			f.ToolList = toolListOf(f, r.URL.Query())
		}
	}
	s.show(w, r, "token", title, "/tokens", f, code)
}

func (s *Server) newTokenPage(w http.ResponseWriter, r *http.Request) {
	s.renderToken(w, r, tokenForm{New: true}, "30d", http.StatusOK)
}

func (s *Server) tokenPage(w http.ResponseWriter, r *http.Request) {
	t, err := s.cfg.Owner.Store.GetToken(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	f := tokenForm{Token: t, CIDRs: strings.Join(t.CIDRs, "\n"),
		TunnelPorts: formatPorts(t.TunnelPorts), Services: strings.Join(t.Services, " "), Shell: t.Shell}
	if t.RatePerMinute > 0 {
		f.Rate = strconv.Itoa(t.RatePerMinute)
	}
	s.renderToken(w, r, f, keepExpiry, http.StatusOK)
}

// tokenFromForm reads the scope the form gives. expires is the lifetime
// chosen.
func (s *Server) tokenFromForm(r *http.Request) (t store.Token, f tokenForm, expires string, problems []string) {
	_ = r.ParseForm()
	f = tokenForm{CIDRs: r.PostFormValue("cidrs"),
		Rate:        strings.TrimSpace(r.PostFormValue("rate")),
		TunnelPorts: r.PostFormValue("tunnel_ports"), Services: r.PostFormValue("services"),
		Shell: r.PostFormValue("shell") != ""}
	t = scopeFromForm(r.PostForm)
	t.Name, t.Kind, t.Shell = strings.TrimSpace(r.PostFormValue("name")), store.TokenAgent, f.Shell
	t.CIDRs = strings.Fields(f.CIDRs)
	var err error
	if t.TunnelPorts, err = parsePorts(f.TunnelPorts); err != nil {
		problems = append(problems, "The "+err.Error()+".")
	}
	t.Services = strings.FieldsFunc(f.Services, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if f.Rate != "" {
		n, err := strconv.Atoi(f.Rate)
		if err != nil || n < 0 {
			problems = append(problems, "The rate is a whole number of calls per minute.")
		}
		t.RatePerMinute = n
	}
	expires = r.PostFormValue("expires")
	if expires != keepExpiry {
		i := slices.IndexFunc(lifetimes, func(l lifetimeChoice) bool { return l.Value == expires })
		switch {
		case i < 0:
			problems = append(problems, "Choose when the token expires.")
		case lifetimes[i].D > 0:
			t.Expires = s.cfg.Now().Add(lifetimes[i].D).UTC().Truncate(time.Second)
		}
	}
	// A token may be for databases only, which are granted once it exists.
	onlyDatabases := s.cfg.Owner.Databases != nil && !t.Connections.Selects() && !t.Tools.Selects()
	if !t.Connections.Selects() && !onlyDatabases {
		problems = append(problems, "Choose the connections the token reaches: all of them, or some by tag or by name.")
	}
	if !t.Tools.Selects() && !onlyDatabases {
		problems = append(problems, "Choose the tools the token may call: all of them, or some by tag or by name.")
	}
	f.Token = t
	return t, f, expires, problems
}

// tokenCreated is shown once, with the secret.
type tokenCreated struct {
	Token  store.Token
	Secret string
	Help   tokenHelp
	// Databases says it can be granted some.
	Databases bool
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	t, f, expires, problems := s.tokenFromForm(r)
	f.New = true
	if !store.NameRe.MatchString(t.Name) {
		problems = append(problems, "A name is lowercase letters, digits, - and _, starting with a letter.")
	}
	if problems != nil {
		f.Problems = problems
		s.renderToken(w, r, f, expires, http.StatusUnprocessableEntity)
		return
	}
	created, secret, err := s.cfg.Owner.CreateToken(who(r), t)
	if err != nil {
		problems, code, ok := refusal(err, "token", t.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		f.Problems = problems
		s.renderToken(w, r, f, expires, code)
		return
	}
	s.show(w, r, "token-created", "Token "+created.Name, "/tokens", tokenCreated{Token: created, Secret: secret, Help: s.tokenHelp(),
		Databases: s.cfg.Owner.Databases != nil}, http.StatusCreated)
}

func (s *Server) updateToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	old, err := s.cfg.Owner.Store.GetToken(name)
	if err != nil {
		s.storeError(w, r, err)
		return
	}
	in, f, expires, problems := s.tokenFromForm(r)
	f.Token.Name, f.Token.Kind, f.Token.Hint, f.Token.Created = old.Name, old.Kind, old.Hint, old.Created
	// The form has no database grants: they are on a tab of their own.
	in.Databases, f.Token.Databases = old.Databases, old.Databases
	if old.Kind != store.TokenAgent {
		problems = []string{"Owner tokens and CLI sessions have no scope to change. Revoke them instead."}
	}
	if expires == keepExpiry {
		in.Expires, f.Token.Expires = old.Expires, old.Expires
	}
	if problems != nil {
		f.Problems = problems
		s.renderToken(w, r, f, expires, http.StatusUnprocessableEntity)
		return
	}
	saved, err := s.cfg.Owner.UpdateToken(who(r), name, in)
	if err != nil {
		problems, code, ok := refusal(err, "token", name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		f.Problems = problems
		s.renderToken(w, r, f, expires, code)
		return
	}
	redirectNotice(w, r, tokenTabs.url(saved.Name, "settings"), "token-saved")
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.cfg.Owner.RevokeToken(who(r), name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.notFound(w, r)
			return
		}
		s.fail(w, r, err)
		return
	}
	redirectNotice(w, r, "/tokens", "token-revoked")
}

// fillTokenTabs fills what a saved token's tabs show.
func (s *Server) fillTokenTabs(f *tokenForm) error {
	t := f.Token
	if t.Kind == store.TokenAgent {
		s.resolveToken(f)
	}
	f.Databases = s.cfg.Owner.Databases != nil && t.Kind == store.TokenAgent
	if f.Databases {
		var err error
		if f.GrantUses, err = s.grantUses(t.Name); err != nil {
			return err
		}
		f.Grants = grantRows(t.Databases)
		if f.GrantForm.Pick, err = s.pickServers(f.GrantForm.Grant.Servers); err != nil {
			return err
		}
	}
	f.Live = s.cfg.Records != nil
	if f.Tab == "activity" && f.Live {
		recs, _ := s.cfg.Records.Read(0, audit.Filter{Actor: t.Name}, tokenActivityRows)
		f.Activity = auditRowsOf(recs)
	}
	f.Tabs = tokenTabs.items(t.Name, f.Tab, func(key string, tab *tabItem) bool {
		switch key {
		case "overview":
			if f.Expired {
				tab.State = "expired"
			}
		case "settings", "tools":
			// Only an agent token has a scope.
			if t.Kind != store.TokenAgent {
				return false
			}
			if key == "tools" {
				tab.Count = len(f.Resolved)
			}
		case "databases":
			tab.Count = len(f.Grants)
			return f.Databases
		}
		return true
	})
	return nil
}

// resolveToken fills what a saved agent token reaches now: the scope as
// saved, not as a refused form holds it.
func (s *Server) resolveToken(f *tokenForm) {
	saved, err := s.cfg.Owner.Store.GetToken(f.Token.Name)
	if err != nil {
		f.ResolveErr = "The token cannot be read now."
		return
	}
	if conns, err := s.cfg.Owner.Store.ListConnections(); err == nil {
		for _, c := range conns {
			if saved.AllowsConnection(&c) {
				f.Targets = append(f.Targets, c.Name)
			}
		}
	}
	if s.cfg.Tools == nil {
		f.ResolveErr = "This GUI runs without a gateway, so it cannot list the tools."
		return
	}
	infos, err := s.cfg.Tools.ToolsFor(saved)
	if err != nil {
		f.ResolveErr = "The tools cannot be listed now."
		return
	}
	for _, ti := range infos {
		f.Resolved = append(f.Resolved, resolvedTool{Name: ti.Name, Why: reasonText(ti.Reason), Description: ti.Description,
			Builtin: ti.Builtin, Writes: ti.Writes, Tags: tagChips(ti.Tags), TagNames: ti.Tags, Targets: ti.Targets})
	}
}

// toolListOf is a token's Tools tab: what it may call now, filtered by the
// query, with a filter for each connection it reaches.
func toolListOf(f tokenForm, q url.Values) filterView {
	rows := make([]toolRow, 0, len(f.Resolved))
	for _, t := range f.Resolved {
		row := toolRow{Name: t.Name, Description: t.Description, Builtin: t.Builtin, Writes: t.Writes,
			Tags: t.TagNames, Own: ownTags(t.TagNames), Why: t.Why, Targets: t.Targets, NoPage: t.URL() == ""}
		row.Type = "built-in"
		if !t.Builtin {
			row.Type = ""
			if i := slices.IndexFunc(t.TagNames, func(tag string) bool { return slices.Contains(spec.Types(), tag) }); i >= 0 {
				row.Type = t.TagNames[i]
			}
		}
		rows = append(rows, row)
	}
	return filterTools(filterView{Base: tokenTabs.url(f.Token.Name, "tools"), Swap: "tool-results", Kinds: toolKinds,
		Connections: f.Targets}, rows, q)
}
