package main

import (
	"os/exec"
	"strings"
	"testing"
)

// The runner is uploaded to servers, so it may depend only on the standard
// library, golang.org/x/sys and airlock's own runner-side packages.
func TestRunnerDependencies(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}
	allowed := []string{
		"github.com/jlrickert/airlock/cmd/airlock-runner",
		"github.com/jlrickert/airlock/internal/runner",
		"github.com/jlrickert/airlock/internal/protocol",
		"github.com/jlrickert/airlock/internal/spec",
		"github.com/jlrickert/airlock/internal/builtin",
		// Standard library only: the relay's lanes and the output cap.
		"github.com/jlrickert/airlock/internal/stripe",
		"github.com/jlrickert/airlock/internal/capbuf",
		"golang.org/x/sys/",
	}
	for _, dep := range strings.Fields(string(out)) {
		ok := false
		for _, a := range allowed {
			if dep == a || (strings.HasSuffix(a, "/") && strings.HasPrefix(dep, a)) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("airlock-runner must not depend on %s", dep)
		}
	}
}
