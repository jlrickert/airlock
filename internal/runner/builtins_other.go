//go:build !linux

package runner

import (
	"context"
	"errors"

	"github.com/jlrickert/airlock/internal/spec"
)

// RunBuiltin is only available on Linux, where the runner runs.
func RunBuiltin(ctx context.Context, name string, vals spec.Values, roots map[string]string) (string, bool, error) {
	return "", false, errors.New("built-in tools run only on Linux")
}
