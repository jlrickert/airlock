package store

import (
	"cmp"

	bolt "go.etcd.io/bbolt"
)

// Settings are the owner's preferences: what a new
// connection starts with.
type Settings struct {
	// A create
	// through the API takes its runner mode, user, port and credential
	// when it leaves them out.
	NewConnection ConnectionDefaults `json:"new_connection,omitzero"`
}

// ConnectionDefaults are what a new connection starts with. Empty fields
// keep airlock's own defaults (port 22, the kept runner).
type ConnectionDefaults struct {
	RunnerMode string `json:"runner_mode,omitempty"`
	User       string `json:"user,omitempty"`
	Port       int    `json:"port,omitempty"`
	Credential string `json:"credential,omitempty"`
}

var keySettings = []byte("settings")

// Settings returns the owner's settings. If
// they cannot be read, it returns the defaults.
func (s *Store) Settings() Settings {
	var st Settings
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		st, _, err = getJSON[Settings](tx.Bucket(bMeta), string(keySettings))
		return err
	})
	if err != nil {
		return Settings{}
	}
	return st
}

// SaveSettings checks and saves the owner's settings.
func (s *Store) SaveSettings(in Settings) (Settings, error) {
	err := s.db.Update(func(tx *bolt.Tx) error {
		if err := checkSettings(tx, &in); err != nil {
			return err
		}
		return putJSON(tx.Bucket(bMeta), keySettings, in)
	})
	return in, err
}

func checkSettings(tx *bolt.Tx, in *Settings) error {
	// A default left empty is checked as the value a connection would get
	// without it.
	d := &in.NewConnection
	if err := checkLogin(cmp.Or(d.User, "root"), cmp.Or(d.Port, 22), cmp.Or(d.RunnerMode, RunnerKept)); err != nil {
		return err
	}
	if d.Credential != "" && tx.Bucket(bCredentials).Get([]byte(d.Credential)) == nil {
		return notFound("credential", d.Credential)
	}
	return nil
}

// ApplyDefaults fills what a connection create left out from the
// settings: runner mode, user, port and credential.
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
