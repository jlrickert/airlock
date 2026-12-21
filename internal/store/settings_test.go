package store

import (
	"errors"
	"slices"
	"testing"
)

func TestSettings(t *testing.T) {
	s := open(t)
	fixture(t, s)
	if got := s.Settings(); got.Theme != ThemeAirlock || got.Scheme != SchemeSystem {
		t.Fatalf("defaults %+v", got)
	}
	in := Settings{Theme: ThemeKanagawa, Scheme: SchemeDark, NewConnection: ConnectionDefaults{
		RunnerMode: RunnerEphemeral, User: "deploy", Port: 2222, Credential: "web-key",
		Tags: []string{"web", "web", "dev"}, AllowShell: true, Roots: map[string]string{"logs": "/var/log"}}}
	got := must[Settings](t)(s.SaveSettings(in))
	if !slices.Equal(got.NewConnection.Tags, []string{"dev", "web"}) {
		t.Fatalf("tags %v", got.NewConnection.Tags)
	}
	if again := s.Settings(); again.Theme != ThemeKanagawa || again.NewConnection.Port != 2222 || !again.NewConnection.AllowShell {
		t.Fatalf("saved %+v", again)
	}
	// Saving settings keeps the sign-in settings.
	o := must[Owner](t)(s.GetOwner())
	if !o.PasswordLogin {
		t.Fatal("settings changed password login")
	}

	for name, bad := range map[string]Settings{
		"theme":  {Theme: "solarized"},
		"scheme": {Scheme: "dim"},
		"runner": {NewConnection: ConnectionDefaults{RunnerMode: "sometimes"}},
		"user":   {NewConnection: ConnectionDefaults{User: "bad user"}},
		"port":   {NewConnection: ConnectionDefaults{Port: 70000}},
		"tag":    {NewConnection: ConnectionDefaults{Tags: []string{"no spaces"}}},
		"root":   {NewConnection: ConnectionDefaults{Roots: map[string]string{"logs": "relative"}}},
	} {
		if _, err := s.SaveSettings(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.SaveSettings(Settings{NewConnection: ConnectionDefaults{Credential: "nope"}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown credential: %v", err)
	}

	// A create takes runner mode, user, port and credential; nothing else.
	c := Connection{Name: "web-9", Host: "web-9.example.com"}
	s.ApplyDefaults(&c)
	if c.RunnerMode != RunnerEphemeral || c.User != "deploy" || c.Port != 2222 || c.Credential != "web-key" || c.Tags != nil || c.AllowShell || c.Roots != nil {
		t.Fatalf("applied %+v", c)
	}
	c = Connection{RunnerMode: RunnerNone, User: "root", Port: 22, Credential: "other"}
	s.ApplyDefaults(&c)
	if c.RunnerMode != RunnerNone || c.User != "root" || c.Port != 22 || c.Credential != "other" {
		t.Fatalf("defaults replaced given values: %+v", c)
	}
}

// Switches are on until turned off, and are stored apart from how the
// owner signs in and from the settings.
func TestSwitches(t *testing.T) {
	s := open(t)
	if sw := must[Switches](t)(s.Switches()); !sw.CLIApproval || !sw.AdmitsSSH(true) || !sw.AdmitsSSH(false) {
		t.Fatalf("default switches = %+v", sw)
	}
	must[Switches](t)(s.SetSwitches(func(sw *Switches) { sw.SSHKeys = false }))
	must[Settings](t)(s.SaveSettings(Settings{Theme: ThemeKanagawa}))
	must[Owner](t)(s.UpdateOwner(func(o *Owner) error { o.PasswordHash = "$argon2id$x"; return nil }))
	sw := must[Switches](t)(s.Switches())
	if sw.AdmitsSSH(false) || !sw.AdmitsSSH(true) || !sw.CLIApproval {
		t.Fatalf("switches = %+v", sw)
	}
	must[Switches](t)(s.SetSwitches(func(sw *Switches) { sw.SSHEndpoint = false }))
	if sw := must[Switches](t)(s.Switches()); sw.AdmitsSSH(true) || sw.AdmitsSSH(false) {
		t.Fatalf("the endpoint switch did not turn logins off: %+v", sw)
	}
	must[Switches](t)(s.SetSwitches(func(sw *Switches) { sw.CLIApproval = false }))
	if sw := must[Switches](t)(s.Switches()); sw.CLIApproval {
		t.Fatalf("the approval switch did not turn off: %+v", sw)
	}
	if s.Settings().Theme != ThemeKanagawa || must[Owner](t)(s.GetOwner()).PasswordHash == "" {
		t.Fatal("a switch changed the settings or the owner")
	}
}
