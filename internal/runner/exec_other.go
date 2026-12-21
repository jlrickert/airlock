//go:build !linux

package runner

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/jlrickert/airlock/internal/protocol"
)

// ExecuteStream is only available on Linux, where the runner runs.
func ExecuteStream(_ context.Context, _ *protocol.Plan, _, _, stderr *os.File) int {
	fmt.Fprintln(stderr, "airlock-runner runs scripts only on Linux")
	return 126
}

// Execute is only available on Linux, where the runner runs.
func Execute(ctx context.Context, p *protocol.Plan) (*protocol.Result, error) {
	return nil, errors.New("airlock-runner runs scripts only on Linux")
}
