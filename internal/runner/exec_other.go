//go:build !linux

package runner

import (
	"context"
	"errors"
)

// Execute is only available on Linux, where the runner runs.
func Execute(ctx context.Context, p *Plan) (*Result, error) {
	return nil, errors.New("airlock-runner runs scripts only on Linux")
}
