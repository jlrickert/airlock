package sshtransport

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// Every command airlockd sends to a server is one of these constant
// strings. The only variable part is a nonce that airlockd generates and
// checks against nonceRe, so nothing from a request, a script or a
// connection's settings ever reaches a remote shell. Paths are relative:
// sshd starts commands in the account's home folder.
const (
	cmdArch      = "uname -m"
	cmdKeptHash  = "sha256sum .airlock/airlock-runner"
	cmdKeptExec  = ".airlock/airlock-runner"
	cmdSweep     = "find . -maxdepth 1 -type d -name '.airlock-run-*' -mmin +10 -exec rm -rf {} +"
	cmdUninstall = "rm -rf .airlock; find . -maxdepth 1 -type d -name '.airlock-run-*' -exec rm -rf {} +"

	tmplKeptUpload  = "umask 077 && mkdir -p .airlock && cat > .airlock/airlock-runner.@ && chmod 700 .airlock/airlock-runner.@ && sha256sum .airlock/airlock-runner.@"
	tmplKeptCommit  = "mv -f .airlock/airlock-runner.@ .airlock/airlock-runner"
	tmplKeptDiscard = "rm -f .airlock/airlock-runner.@"
	tmplEphUpload   = "umask 077 && mkdir .airlock-run-@ && cat > .airlock-run-@/r && chmod 700 .airlock-run-@/r && sha256sum .airlock-run-@/r"
	tmplEphExec     = ".airlock-run-@/r"
	tmplEphDiscard  = "rm -rf .airlock-run-@"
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
