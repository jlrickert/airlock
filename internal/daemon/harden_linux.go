//go:build linux

package daemon

import "golang.org/x/sys/unix"

// hardenProcess stops core dumps and ptrace by other processes of the same
// user, so the unlocked vault key cannot be read from memory that way.
func hardenProcess() error {
	return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}
