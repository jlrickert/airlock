package store

import (
	"cmp"
	"slices"

	bolt "go.etcd.io/bbolt"

	"github.com/jlrickert/airlock/internal/spec"
)

// Themes the web GUI offers. Kanagawa is Lotus in light mode and Wave in
// dark; kanagawa-dragon is Lotus and Dragon.
const (
	ThemeAirlock        = "airlock"
	ThemeKanagawa       = "kanagawa"
	ThemeKanagawaDragon = "kanagawa-dragon"
)

// Schemes: follow the system, or always light or dark.
const (
	SchemeSystem = "system"
	SchemeLight  = "light"
	SchemeDark   = "dark"
)

// Themes lists the themes, the default first.
func Themes() []string { return []string{ThemeAirlock, ThemeKanagawa, ThemeKanagawaDragon} }

// Schemes lists the schemes, the default first.
func Schemes() []string { return []string{SchemeSystem, SchemeLight, SchemeDark} }

// Settings are the owner's preferences: how the GUI looks, and what a new
// connection starts with.
type Settings struct {
	Theme  string `json:"theme,omitempty"`
	Scheme string `json:"scheme,omitempty"`
	// NewConnection pre-fills the GUI's New connection form. A create
	// through the API takes its runner mode, user, port and credential
	// when it leaves them out.
	NewConnection ConnectionDefaults `json:"new_connection,omitzero"`
}

// ConnectionDefaults are what a new connection starts with. Empty fields
// keep airlock's own defaults (port 22, the kept runner).
type ConnectionDefaults struct {
	RunnerMode string            `json:"runner_mode,omitempty"`
	User       string            `json:"user,omitempty"`
	Port       int               `json:"port,omitempty"`
	Credential string            `json:"credential,omitempty"`
	Tags       []string          `json:"tags,omitempty"`
	AllowShell bool              `json:"allow_shell,omitempty"`
	Roots      map[string]string `json:"roots,omitempty"`
}

// withDefaults fills the theme and scheme.
func (s Settings) withDefaults() Settings {
	if s.Theme == "" {
		s.Theme = ThemeAirlock
	}
	if s.Scheme == "" {
		s.Scheme = SchemeSystem
	}
	return s
}

var keySettings = []byte("settings")

// Settings returns the owner's settings, with the defaults filled in. If
// they cannot be read, it returns the defaults.
func (s *Store) Settings() Settings {
	var st Settings
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		st, _, err = getJSON[Settings](tx.Bucket(bMeta), string(keySettings))
		return err
	})
	if err != nil {
		return Settings{}.withDefaults()
	}
	return st.withDefaults()
}

// SaveSettings checks and saves the owner's settings.
func (s *Store) SaveSettings(in Settings) (Settings, error) {
	in = in.withDefaults()
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := checkSettings(tx, &in); err != nil {
			return err
		}
		return putJSON(tx.Bucket(bMeta), keySettings, in)
	})
	return in, err
}

func checkSettings(tx *bolt.Tx, in *Settings) error {
	if !slices.Contains(Themes(), in.Theme) {
		return invalid("theme must be airlock, kanagawa or kanagawa-dragon")
	}
	if !slices.Contains(Schemes(), in.Scheme) {
		return invalid("scheme must be system, light or dark")
	}
	// A default left empty is checked as the value a connection would get
	// without it.
	d := &in.NewConnection
	if err := checkLogin(cmp.Or(d.User, "root"), cmp.Or(d.Port, 22), cmp.Or(d.RunnerMode, RunnerKept)); err != nil {
		return err
	}
	if d.Credential != "" && tx.Bucket(bCredentials).Get([]byte(d.Credential)) == nil {
		return notFound("credential", d.Credential)
	}
	d.Tags = spec.NormalizeTags(d.Tags)
	if err := spec.CheckTags(d.Tags); err != nil {
		return invalid("%v", err)
	}
	if err := checkRoots(d.Roots); err != nil {
		return err
	}
	if len(d.Roots) == 0 {
		d.Roots = nil
	}
	return nil
}

// ApplyDefaults fills what a connection create left out from the
// settings: runner mode, user, port and credential. Tags and roots are
// never filled here, and nor are shells: a create that leaves them out means none.
func (s *Store) ApplyDefaults(c *Connection) {
	d := s.Settings().NewConnection
	if c.RunnerMode == "" {
		c.RunnerMode = d.RunnerMode
	}
	if c.User == "" {
		c.User = d.User
	}
	if c.Port == 0 {
		c.Port = d.Port
	}
	if c.Credential == "" {
		c.Credential = d.Credential
	}
}
