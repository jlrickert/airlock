package web

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/jlrickert/airlock/internal/store"
)

// themeChoice is one theme on the Settings page.
type themeChoice struct {
	Name, Title, About string
}

var themeChoices = []themeChoice{
	{store.ThemeAirlock, "airlock", "Warm rose on cream, or on plum at night."},
	{store.ThemeKanagawa, "Kanagawa", "Lotus in light mode, Wave in dark."},
	{store.ThemeKanagawaDragon, "Kanagawa Dragon", "Lotus in light mode, Dragon in dark."},
}

var schemeChoices = []option{
	{Value: store.SchemeSystem, Label: "System", Small: "light or dark, as your device is set"},
	{Value: store.SchemeLight, Label: "Light"},
	{Value: store.SchemeDark, Label: "Dark"},
}

type settingsData struct {
	Settings store.Settings
	Themes   []themeChoice
	Schemes  []option
	// Tab is the tab shown: "appearance" or "connections". Problem is why
	// its form was refused.
	Tab     string
	Tabs    []tabItem
	Problem string
	// Appearance is the appearance form's choice; Conn the new connection
	// defaults as a form. Both are what was sent after a refusal.
	Appearance store.Settings
	Conn       connForm
}

// settingsURL is the address of a Settings tab.
var settingsTabs = tabSet{Base: "/settings", Tabs: []tabDef{{"appearance", "Appearance"}, {"connections", "New connections"}}}

// defaultsForm is the new connection defaults as the form shows them.
func defaultsForm(d store.ConnectionDefaults) connForm {
	f := connForm{RunnerMode: d.RunnerMode, User: d.User, Credential: d.Credential, Tags: d.Tags,
		Roots: formatPairs(d.Roots), AllowShell: d.AllowShell}
	if d.Port != 0 {
		f.Port = strconv.Itoa(d.Port)
	}
	return f
}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, d settingsData, code int) {
	d.Settings = s.cfg.Owner.Store.Settings()
	d.Themes, d.Schemes = themeChoices, schemeChoices
	if d.Problem == "" {
		// A fresh tab shows what is saved; a refused one what was sent.
		d.Appearance, d.Conn = d.Settings, defaultsForm(d.Settings.NewConnection)
	}
	if err := s.fillChoices(&d.Conn); err != nil {
		s.fail(w, r, err)
		return
	}
	d.Conn.TagPick.ID = "nc"
	d.Tabs = settingsTabs.items("", d.Tab, nil)
	s.show(w, r, "settings", "Settings", "/settings", d, code)
}

// settingsPage is a Settings tab: /settings (appearance) or
// /settings/connections.
func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request) {
	d := settingsData{Tab: settingsTabs.of(r)}
	s.renderSettings(w, r, d, http.StatusOK)
}

// saveSettings saves one group and reports a refusal in its dialog.
func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, d settingsData, apply func(*store.Settings)) {
	if _, err := s.cfg.Owner.UpdateSettings(who(r), d.Tab, apply); err != nil {
		msg, _, ok := userError(err)
		if !ok {
			s.fail(w, r, err)
			return
		}
		d.Problem = upperFirst(msg) + "."
		s.renderSettings(w, r, d, http.StatusUnprocessableEntity)
		return
	}
	redirectNotice(w, r, settingsTabs.url("", d.Tab), "settings-saved")
}

func (s *Server) saveAppearance(w http.ResponseWriter, r *http.Request) {
	in := store.Settings{Theme: r.PostFormValue("theme"), Scheme: r.PostFormValue("scheme")}
	d := settingsData{Tab: "appearance", Appearance: in}
	s.saveSettings(w, r, d, func(st *store.Settings) { st.Theme, st.Scheme = in.Theme, in.Scheme })
}

func (s *Server) saveConnectionDefaults(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := connForm{RunnerMode: get("runner_mode"), User: get("user"), Port: get("port"), Credential: get("credential"),
		AllowShell: r.PostFormValue("allow_shell") != "", Modes: map[string]string{}}
	f.Roots, f.Modes["roots"] = readKV(r.PostForm, "roots")
	f.Tags, f.NewTags = readTags(r.PostForm)
	d := settingsData{Tab: "connections", Conn: f}
	in := store.ConnectionDefaults{RunnerMode: f.RunnerMode, User: f.User, Credential: f.Credential, Tags: f.Tags,
		AllowShell: f.AllowShell}
	if f.Port != "" {
		n, err := strconv.Atoi(f.Port)
		if err != nil || n < 1 || n > 65535 {
			d.Problem = "The port is a number from 1 to 65535, or empty for 22."
			s.renderSettings(w, r, d, http.StatusUnprocessableEntity)
			return
		}
		in.Port = n
	}
	roots, err := parsePairs("Roots", f.Roots)
	if err != nil {
		d.Problem = err.Error() + "."
		s.renderSettings(w, r, d, http.StatusUnprocessableEntity)
		return
	}
	in.Roots = roots
	// Shells on by default is as sensitive as turning them on.
	if in.AllowShell && !s.cfg.Owner.Store.Settings().NewConnection.AllowShell && !s.freshFor(w, r) {
		return
	}
	s.saveSettings(w, r, d, func(st *store.Settings) { st.NewConnection = in })
}
