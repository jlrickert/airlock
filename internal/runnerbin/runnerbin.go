// Package runnerbin holds the airlock-runner binaries that airlockd uploads
// to servers. They are embedded only when built with -tags embedrunner
// (scripts/build.sh does this); otherwise Get reports ErrNotEmbedded.
package runnerbin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
)

// Binary is one runner build.
type Binary struct {
	Arch   string
	Data   []byte
	SHA256 string
}

// ErrNotEmbedded means this build carries no runner binaries.
var ErrNotEmbedded = errors.New("runner binaries are not embedded in this build (build with scripts/build.sh)")

// embedded maps a Go architecture name to the binary; filled by embed.go.
var embedded = map[string][]byte{}

var (
	sumsOnce sync.Once
	sums     map[string]string
)

// Get returns the runner for a Go architecture name (amd64, arm64).
func Get(arch string) (Binary, error) {
	data, ok := embedded[arch]
	if !ok {
		if len(embedded) == 0 {
			return Binary{}, ErrNotEmbedded
		}
		return Binary{}, fmt.Errorf("no runner for architecture %q", arch)
	}
	sumsOnce.Do(func() {
		sums = map[string]string{}
		for a, d := range embedded {
			s := sha256.Sum256(d)
			sums[a] = hex.EncodeToString(s[:])
		}
	})
	return Binary{Arch: arch, Data: data, SHA256: sums[arch]}, nil
}

// Arch maps `uname -m` output to a Go architecture name.
func Arch(unameM string) (string, error) {
	switch m := strings.TrimSpace(unameM); m {
	case "x86_64", "amd64":
		return "amd64", nil
	case "aarch64", "arm64", "armv8l":
		return "arm64", nil
	default:
		return "", fmt.Errorf("unsupported architecture %q", m)
	}
}
