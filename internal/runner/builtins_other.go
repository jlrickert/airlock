//go:build !linux

package runner

import (
	"context"
	"errors"

	"github.com/jlrickert/airlock/internal/spec"
)

// RunBuiltin is only available on Linux, where the runner runs.
func RunBuiltin(ctx context.Context, name string, vals spec.Values, roots map[string]string) (out string, truncated bool, next int, err error) {
	return "", false, 0, errors.New("built-in tools run only on Linux")
}
