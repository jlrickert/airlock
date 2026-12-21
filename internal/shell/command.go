package shell

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/capbuf"
	"github.com/jlrickert/airlock/internal/recording"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/transport"
)

// CommandResult is the outcome of RunCommand.
type CommandResult struct {
	Exit      transport.Exit
	Stdout    []byte
	Stderr    []byte
	TimedOut  bool
	Truncated bool
	Recording string
	Reason    string
}

// RunCommand runs one command for an agent's run_command call: no
// terminal and no stdin, output from the account's startup files dropped,
// stdout and stderr each kept up to maxOut bytes (the recording keeps all
// of it), and a timeout after which the command is sent TERM and then
// closed.
func (s *Service) RunCommand(ctx context.Context, who access.Principal, conn store.Connection, command string, timeout time.Duration, maxOut int) (CommandResult, error) {
	ss, err := s.Start(ctx, who, conn, transport.SessionRequest{Command: command, DropStartup: true}, recording.KindRunCommand)
	if err != nil {
		return CommandResult{}, err
	}
	out, errOut := &capbuf.Buffer{Max: maxOut}, &capbuf.Buffer{Max: maxOut}
	var timedOut atomic.Bool
	stop := context.AfterFunc(ctx, func() { ss.End(ReasonClient) })
	defer stop()
	timer := time.AfterFunc(timeout, func() {
		timedOut.Store(true)
		ss.Signal("TERM")
		time.AfterFunc(5*time.Second, func() { ss.End(ReasonTimeout) })
	})
	defer timer.Stop()
	res := ss.Run(nil, out, errOut)
	if timedOut.Load() && res.Reason == ReasonExited {
		res.Reason = ReasonTimeout
	}
	return CommandResult{Exit: res.Exit, Stdout: out.Bytes(), Stderr: errOut.Bytes(), TimedOut: timedOut.Load(),
		Truncated: out.Truncated() || errOut.Truncated(), Recording: res.Recording, Reason: res.Reason}, nil
}
