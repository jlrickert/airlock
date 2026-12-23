package database

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jlrickert/siphon/engine"
)

func TestCheckRestricted(t *testing.T) {
	for version, ok := range map[string]bool{
		"pg_dump (PostgreSQL) 19.1 (Debian 19.1-1.pgdg13+1)": true,
		"psql (PostgreSQL) 18.0":                             true,
		"psql (PostgreSQL) 17.6":                             true,
		"psql (PostgreSQL) 17.5":                             false,
		"psql (PostgreSQL) 16.10":                            true,
		"psql (PostgreSQL) 16.9":                             false,
		"psql (PostgreSQL) 12.22":                            false,
		"psql (PostgreSQL) 17beta1":                          false,
		"something else":                                     false,
	} {
		if err := checkRestricted(version); (err == nil) != ok {
			t.Errorf("%s: %v, want ok %v", version, err, ok)
		}
	}
}

// script writes an executable shell script.
func script(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "program")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestProgramsCheck(t *testing.T) {
	ctx := context.Background()
	good, old := script(t, "echo 'psql (PostgreSQL) 18.1'"), script(t, "echo 'psql (PostgreSQL) 17.2'")
	if err := (Programs{Paths: map[string]string{"pg_dump": good, "psql": good}}).Check(ctx, engine.PostgreSQL); err != nil {
		t.Error(err)
	}
	err := Programs{Paths: map[string]string{"pg_dump": good, "psql": old}}.Check(ctx, engine.PostgreSQL)
	if !errors.Is(err, ErrPrograms) || !strings.Contains(err.Error(), "17.6 or later") {
		t.Errorf("an old psql: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if err := (Programs{}).Check(ctx, engine.MariaDB); !errors.Is(err, ErrPrograms) {
		t.Errorf("no programs: %v", err)
	}
	if err := (Programs{Paths: map[string]string{"mysqldump": good, "mysql": good}}).Check(ctx, engine.MariaDB); err != nil {
		t.Errorf("the old names: %v", err)
	}
}

// What airlockd was started with does not reach the programs.
func TestRuntimeEnvironment(t *testing.T) {
	t.Setenv("AIRLOCK_VAULT_KEY", "hush")
	t.Setenv("CREDENTIALS_DIRECTORY", "/run/credentials/airlockd.service")
	rt, err := newRuntime("/nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, kv := range rt.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"HOME", "LC_ALL", "PATH", "TZ"}; !slices.Equal(names, want) {
		t.Errorf("environment %v, want %v", names, want)
	}
	if _, err := newRuntime("relative"); err == nil {
		t.Error("a relative home was accepted")
	}
}
