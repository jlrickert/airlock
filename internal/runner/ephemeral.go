package runner

import (
	"os"
	"path/filepath"
	"regexp"
)

// EphemeralDirRe names the folder an ephemeral runner is uploaded into,
// directly in the account's home folder.
var EphemeralDirRe = regexp.MustCompile(`^\.airlock-run-[0-9a-f]{32}$`)

// CleanupEphemeral removes the runner's own binary and folder when it runs
// from an ephemeral upload folder. Linux keeps a running program alive after
// its file is removed, so nothing is left behind even if the call fails.
// It reports whether it removed anything.
func CleanupEphemeral(home string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	return cleanupEphemeral(exe, home)
}

func cleanupEphemeral(exe, home string) bool {
	dir := filepath.Dir(exe)
	if !EphemeralDirRe.MatchString(filepath.Base(dir)) || filepath.Clean(filepath.Dir(dir)) != filepath.Clean(home) {
		return false
	}
	_ = os.Remove(exe)
	_ = os.Remove(dir)
	return true
}
