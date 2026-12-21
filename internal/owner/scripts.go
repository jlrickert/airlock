package owner

import (
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/spec"
	"github.com/jlrickert/airlock/internal/store"
)

// Script records: Subject is the script.
const (
	ScriptSave   = "script_save"
	ScriptDelete = "script_delete"
)

// SaveScript saves a new version of a script and makes it current. An
// edit with a Base that is no longer the latest version is
// store.ErrStale.
func (s *Service) SaveScript(who audit.Actor, def spec.Definition, body []byte, e store.ScriptEdit) (store.ScriptVersion, error) {
	v, err := s.Store.SaveScript(def, body, e)
	if err != nil {
		return v, err
	}
	s.record(ScriptSave, who, "", v.Script, nil, "version", v.Version)
	return v, nil
}

// DeleteScript deletes a script.
func (s *Service) DeleteScript(who audit.Actor, name string) error {
	if err := s.Store.DeleteScript(name); err != nil {
		return err
	}
	s.record(ScriptDelete, who, "", name, nil)
	return nil
}
