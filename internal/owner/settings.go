package owner

import (
	"github.com/jlrickert/airlock/internal/audit"
	"github.com/jlrickert/airlock/internal/store"
)

// Settings records. A switch record's Subject is the switch.
const (
	SettingsSave = "settings_save"
	SwitchSet    = "switch_set"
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

// The owner's switches, by name.
const (
	SwitchCLIApproval = "cli_approval"
	SwitchSSHEndpoint = "ssh_endpoint"
	SwitchSSHKeys     = "ssh_keys"
	SwitchSSHCerts    = "ssh_certs"
)

// SetSwitch turns one of the owner's switches on or off.
func (s *Service) SetSwitch(who audit.Actor, name string, on bool) error {
	set := map[string]func(*store.Switches){
		SwitchCLIApproval: func(w *store.Switches) { w.CLIApproval = on },
		SwitchSSHEndpoint: func(w *store.Switches) { w.SSHEndpoint = on },
		SwitchSSHKeys:     func(w *store.Switches) { w.SSHKeys = on },
		SwitchSSHCerts:    func(w *store.Switches) { w.SSHCerts = on },
	}[name]
	if set == nil {
		return badRequest("there is no switch %q", name)
	}
	if _, err := s.Store.SetSwitches(set); err != nil {
		return err
	}
	s.record(SwitchSet, who, "", name, nil, "on", on)
	return nil
}
