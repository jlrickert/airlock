package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The airlock binary talks to the server through internal/wire, so none
// of the server's own packages may end up in it.
func TestClientDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	const internal = "github.com/jlrickert/airlock/internal/"
	server := []string{
		"access",
		"api",
		"approval",
		"daemon",
		"database",
		"gateway",
		"live",
		"metrics",
		"owner",
		"runner",
		"shell",
		"sshd",
		"transport",
		"tunnel",
		"web",
	}
	for _, dep := range strings.Fields(string(out)) {
		if strings.HasPrefix(dep, "github.com/jlrickert/siphon") {
			t.Errorf("airlock must not depend on %s", dep)
		}
		for _, s := range server {
			if dep == internal+s || strings.HasPrefix(dep, internal+s+"/") {
				t.Errorf("airlock must not depend on %s", dep)
			}
		}
	}
}
