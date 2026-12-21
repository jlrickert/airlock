//go:build !linux

package runner

import (
	"context"
	"errors"

	"github.com/jlrickert/airlock/internal/protocol"
)

// Execute is only available on Linux, where the runner runs.
func Execute(ctx context.Context, p *protocol.Plan) (*protocol.Result, error) {
	return nil, errors.New("airlock-runner runs scripts only on Linux")
}
