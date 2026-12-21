package owner

import (
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// Settings records.
const (
	SettingsSave = "settings_save"
)

// UpdateSettings applies fn to the owner's settings and saves them. group
// names the part changed, for the record ("all" when they are replaced).
func (s *Service) UpdateSettings(who audit.Actor, group string, fn func(*store.Settings)) (store.Settings, error) {
	st := s.Store.Settings()
	fn(&st)
	out, err := s.Store.SaveSettings(st)
	if err != nil {
		return out, err
	}
	s.record(SettingsSave, who, "", "", nil, "group", group)
	return out, nil
}
