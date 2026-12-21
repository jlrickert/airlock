package web

import (
	"net/http"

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
	// Tab is the tab shown: "appearance". Problem is why
	// its form was refused.
	Tab     string
	Tabs    []tabItem
	Problem string
	// Appearance is the appearance form's choice. Both are what was sent after a refusal.
	Appearance store.Settings
}

// settingsURL is the address of a Settings tab.
var settingsTabs = tabSet{Base: "/settings", Tabs: []tabDef{{"appearance", "Appearance"}}}

func (s *Server) renderSettings(w http.ResponseWriter, r *http.Request, d settingsData, code int) {
	d.Settings = s.cfg.Owner.Store.Settings()
	d.Themes, d.Schemes = themeChoices, schemeChoices
	if d.Problem == "" {
		// A fresh tab shows what is saved; a refused one what was sent.
		d.Appearance = d.Settings
	}
	d.Tabs = settingsTabs.items("", d.Tab, nil)
	s.show(w, r, "settings", "Settings", "/settings", d, code)
}

// settingsPage is a Settings tab: /settings (appearance).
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
