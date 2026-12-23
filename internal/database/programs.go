// Package database moves the databases on airlock's connections: it lists
// what they hold, transfers between them, backs them up and restores
// them. Package siphon does the work; this package reaches the servers
// over airlock's own SSH, logs in with passwords from its vault, and
// holds agents to their tokens' tables.
package database

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/cli-toolkit/toolkit"

	"github.com/jlrickert/siphon/engine"
)

// ErrPrograms means a client program airlockd needs is missing, or too old
// to be given SQL that another server wrote.
var ErrPrograms = errors.New("database client programs")

// Programs finds the client programs that dump and load databases:
// pg_dump and psql, mariadb-dump and mariadb. They run beside airlockd, as
// its user.
type Programs struct {
	// Paths names programs that are not on the PATH, by program name.
	Paths map[string]string
}

// ProgramNames are the programs of each engine.
var ProgramNames = map[engine.Kind][]string{
	engine.PostgreSQL: {"pg_dump", "psql"},
	engine.MariaDB:    {"mariadb-dump", "mariadb"},
}

// oldNames are what MariaDB's programs were called before.
var oldNames = map[string]string{"mariadb-dump": "mysqldump", "mariadb": "mysql"}

// Look finds a program by its name, as exec.LookPath does.
func (p Programs) Look(name string) (string, error) {
	if path := p.Paths[name]; path != "" {
		return path, nil
	}
	return exec.LookPath(name)
}

// programTime bounds asking a program for its version.
const programTime = 10 * time.Second

// Check makes sure an engine's programs are there, and that PostgreSQL's
// are of a release that does not run commands found in a dump. A dump is
// SQL another server had a hand in, and psql obeys backslash commands in
// what it reads, "run this program" among them; since the releases in
// restrictedSince pg_dump writes \restrict, which turns them off. (siphon
// runs MariaDB's client in binary mode, which has none.)
func (p Programs) Check(ctx context.Context, kind engine.Kind) error {
	for _, name := range ProgramNames[kind] {
		path, err := p.Look(name)
		if old := oldNames[name]; err != nil && old != "" {
			path, err = p.Look(old)
		}
		if err != nil {
			return fmt.Errorf("%w: %s is not installed on the airlockd host", ErrPrograms, name)
		}
		if kind != engine.PostgreSQL {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, programTime)
		cmd := exec.CommandContext(ctx, path, "--version") // #nosec G204 -- the operator's configured program
		cmd.Env = bareEnv{}.Environ()
		out, err := cmd.Output()
		cancel()
		if err != nil {
			return fmt.Errorf("%w: %s --version: %w", ErrPrograms, path, err)
		}
		if err := checkRestricted(string(out)); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrPrograms, path, err)
		}
	}
	return nil
}

var (
	versionRe = regexp.MustCompile(`\(PostgreSQL\) (\d+)(?:\.(\d+))?`)
	// restrictedSince is each major release's first minor one with
	// \restrict; later majors have always had it.
	restrictedSince = map[int]int{13: 22, 14: 19, 15: 14, 16: 10, 17: 6}
)

// checkRestricted reports whether the PostgreSQL program that printed
// version knows \restrict.
func checkRestricted(version string) error {
	m := versionRe.FindStringSubmatch(version)
	if m == nil {
		return fmt.Errorf("cannot read its version from %q", strings.TrimSpace(version))
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	since, listed := restrictedSince[major]
	if major > 17 || (listed && minor >= since) {
		return nil
	}
	if !listed {
		return fmt.Errorf("release %d is too old; install 18 or later", major)
	}
	return fmt.Errorf("release %d.%d runs commands found in a dump; install %d.%d or later", major, minor, major, since)
}

// bareEnv is the environment the programs get: enough to run, and nothing
// of airlockd's own, whose environment may hold the vault key or lead to
// it.
type bareEnv struct {
	toolkit.OsEnv
	home string
}

const programPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/homebrew/bin"

func (e bareEnv) Environ() []string {
	env := []string{"PATH=" + programPath, "LC_ALL=C.UTF-8", "TZ=UTC"}
	if e.home != "" {
		env = append(env, "HOME="+e.home)
	}
	return env
}

// newRuntime is the runtime siphon works in: airlockd's files and clock,
// and the bare environment. home is an empty directory the programs take
// for their user's.
func newRuntime(home string) (*toolkit.Runtime, error) {
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("database programs' home %q is not absolute", home)
	}
	return toolkit.NewRuntime(toolkit.WithRuntimeEnv(&bareEnv{home: home}))
}
