package sshtransport

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/jlrickert/airlock/internal/protocol"
)

// Every command airlockd sends to a server is one of these constant
// strings. The only variable part is a nonce that airlockd generates and
// checks against nonceRe, so nothing from a request, a script or a
// connection's settings ever reaches a remote shell. Paths are relative:
// sshd starts commands in the account's home folder.
const (
	cmdArch     = "uname -m"
	cmdKeptHash = "sha256sum .airlock/airlock-runner"
	cmdKeptExec = ".airlock/airlock-runner"
	// argStream follows a runner exec command to start a stream script.
	argStream    = " stream"
	cmdSweep     = "find . -maxdepth 1 -type d -name '.airlock-run-*' -mmin +10 -exec rm -rf {} +"
	cmdUninstall = "rm -rf .airlock; find . -maxdepth 1 -type d -name '.airlock-run-*' -exec rm -rf {} +"

	tmplKeptUpload  = "umask 077 && mkdir -p .airlock && cat > .airlock/airlock-runner.@ && chmod 700 .airlock/airlock-runner.@ && sha256sum .airlock/airlock-runner.@"
	tmplKeptCommit  = "mv -f .airlock/airlock-runner.@ .airlock/airlock-runner"
	tmplKeptDiscard = "rm -f .airlock/airlock-runner.@"
	tmplEphUpload   = "umask 077 && mkdir .airlock-run-@ && cat > .airlock-run-@/r && chmod 700 .airlock-run-@/r && sha256sum .airlock-run-@/r"
	tmplEphExec     = ".airlock-run-@/r"
	tmplEphDiscard  = "rm -rf .airlock-run-@"
)

// Runner mode none sends no runner. These commands do its work with the
// server's own tools. Each is constant: the values of a call (environment,
// arguments, script, interpreter paths) travel on stdin, one base64 line
// each, so nothing variable ever reaches a shell's parser. They run under
// /bin/sh whatever the account's login shell is, and contain no single
// quote, no "!" but "$!" and no newline, so bash, zsh, fish and csh all
// pass the quoted part through untouched (csh does not expand history
// under -c, which is how sshd runs a command).
//
// sshd starts each through the account's login shell, whose startup files
// may print something (a banner, a version manager's notice). So each
// prints shellMark on stdout (and the run command on stderr too) before
// its own output, and everything up to the mark is dropped.
const (
	shellMark = protocol.Mark

	// cmdShellSetup prints the home folder, then "missing NAME" for each
	// tool the other commands need that the server lacks. BusyBox's
	// timeout neither ends the whole process group nor exits 124, so it
	// counts as missing.
	cmdShellSetup = `exec /bin/sh -c 'echo ` + shellMark + `; printf "%s\n" "$HOME"; for c in env base64 timeout readlink find; do command -v "$c" >/dev/null 2>&1 || printf "missing %s\n" "$c"; done; case "$(readlink -f "$(command -v timeout)" 2>/dev/null)" in *busybox*) echo "missing coreutils-timeout";; esac'`

	// cmdShellCheck reads interpreter paths and prints one status line for
	// each: ok, missing, not-regular, not-executable, not-root or writable.
	// It is runner.CheckInterpreterOwnership in shell. A path keeps its
	// trailing newlines through the x suffix, as in cmdShellRun.
	cmdShellCheck = `exec /bin/sh -c 'echo ` + shellMark + `; c() { r=$(readlink -f "$1" 2>/dev/null) || r=""; if [ -z "$r" ]; then echo missing; elif [ -e "$r" ]; then if [ -f "$r" ]; then if [ -x "$r" ]; then if [ -z "$(find "$r" -user 0)" ]; then echo not-root; elif [ -n "$(find "$r" -perm -020 -o -perm -002)" ]; then echo writable; else echo ok; fi; else echo not-executable; fi; else echo not-regular; fi; else echo missing; fi; }; while IFS= read -r l; do v=$(printf %s "$l" | base64 -d; echo x); c "${v%x}"; done'`

	// cmdShellRun reads the timeout in seconds, the folder to run in, a
	// count, that many words (environment entries, then the interpreter
	// and its arguments), and finally the script. The script reaches the
	// interpreter as /dev/fd/3, a pipe; stdin is /dev/null; the
	// environment is exactly the given entries; timeout ends the whole
	// process group when time runs out. When the script ends first, what
	// it left running in the background is killed too, as the runner
	// does, so nothing outlives the call or holds its output open. A value
	// keeps its trailing newlines through the x suffix.
	cmdShellRun = `exec /bin/sh -c 'r() { IFS= read -r l || exit 125; v=$(printf %s "$l" | base64 -d; echo x); v=${v%x}; }; r; t=$v; r; cd "$v" || exit 125; r; n=$v; set --; while [ "$n" -gt 0 ]; do r; set -- "$@" "$v"; n=$((n-1)); done; b=$(base64 -d; echo x); b=${b%x}; echo ` + shellMark + `; echo ` + shellMark + ` >&2; printf %s "$b" | { exec 3<&0 </dev/null; timeout -k 5 "$t" env -i "$@" & p=$!; wait "$p"; s=$?; kill -s KILL -- "-$p" 2>/dev/null; exit "$s"; }'`
	// cmdShellStream is cmdShellRun for a stream script: the script is one
	// more base64 line, and what follows on stdin is the script's own
	// stdin. read takes a line a byte at a time, so nothing of the stream
	// is lost. A shell without job control gives a background command
	// /dev/null as stdin, so the saved stdin (4) is put back by name.
	cmdShellStream = `exec /bin/sh -c 'r() { IFS= read -r l || exit 125; v=$(printf %s "$l" | base64 -d; echo x); v=${v%x}; }; r; t=$v; r; cd "$v" || exit 125; r; n=$v; set --; while [ "$n" -gt 0 ]; do r; set -- "$@" "$v"; n=$((n-1)); done; r; b=$v; echo ` + shellMark + `; echo ` + shellMark + ` >&2; exec 4<&0; printf %s "$b" | { exec 3<&0; timeout -k 5 "$t" env -i "$@" <&4 4<&- & p=$!; exec 4<&-; wait "$p"; s=$?; kill -s KILL -- "-$p" 2>/dev/null; exit "$s"; }'`
)

var nonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// withNonce fills a template. It panics on a malformed nonce: that would
// be a bug in airlockd, never input from outside.
func withNonce(tmpl, nonce string) string {
	if !nonceRe.MatchString(nonce) {
		panic(fmt.Sprintf("sshtransport: bad nonce %q", nonce))
	}
	return strings.ReplaceAll(tmpl, "@", nonce)
}

// parseSum reads the hash from sha256sum output.
func parseSum(out []byte) string {
	f := strings.Fields(string(out))
	if len(f) == 0 || len(f[0]) != 64 {
		return ""
	}
	return f[0]
}
