package runner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/jlrickert/airlock/internal/protocol"
)

// ServeStream handles "airlock-runner stream": it reads one request from
// stdin and runs its stream script with the rest of stdin, and stdout and
// stderr, handed straight to the script. It prints protocol.Mark on
// stdout and stderr just before the script starts. A refusal is the mark
// and one JSON protocol.Error line on stderr, and exit code
// protocol.StreamRefused. Otherwise it returns the script's exit code.
func ServeStream(ctx context.Context, stdin, stdout, stderr *os.File, cfg Config) int {
	if cfg.CheckInterpreter == nil {
		cfg.CheckInterpreter = CheckInterpreterOwnership
	}
	refuse := func(e *protocol.Error) int {
		line, _ := json.Marshal(e)
		fmt.Fprintf(stderr, "%s\n%s\n", protocol.Mark, line)
		return protocol.StreamRefused
	}
	req, perr := protocol.ReadStreamRequest(stdin)
	if perr != nil {
		return refuse(perr)
	}
	plan, perr := protocol.PlanStream(&req, cfg.Home, cfg.CheckInterpreter)
	if perr != nil {
		return refuse(perr)
	}
	return ExecuteStream(ctx, plan, stdin, stdout, stderr)
}
