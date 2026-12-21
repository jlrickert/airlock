//go:build linux

package runner

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/jlrickert/airlock/internal/capbuf"
	"github.com/jlrickert/airlock/internal/protocol"
)

// KillGrace is how long a timed-out process group has between SIGTERM and
// SIGKILL.
var KillGrace = 5 * time.Second

// sealedScript puts the script into an anonymous memory file and seals it
// so nothing can change it while it runs.
func sealedScript(script []byte) (*os.File, error) {
	fd, err := unix.MemfdCreate("airlock-script", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, fmt.Errorf("memfd: %w", err)
	}
	f := os.NewFile(uintptr(fd), "airlock-script")
	if _, err := f.Write(script); err != nil {
		f.Close()
		return nil, fmt.Errorf("memfd write: %w", err)
	}
	seals := unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		f.Close()
		return nil, fmt.Errorf("memfd seal: %w", err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Execute runs a plan: the script as fd 3, no shell, its own process group,
// stdin from /dev/null, output capped, and the whole group killed on
// timeout and after exit.
func Execute(ctx context.Context, p *protocol.Plan) (*protocol.Result, error) {
	script, err := sealedScript(p.Script)
	if err != nil {
		return nil, err
	}
	defer script.Close()

	stdout := &capbuf.Buffer{Max: int(p.MaxOutput)}
	stderr := &capbuf.Buffer{Max: int(p.MaxOutput)}
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		outR.Close()
		outW.Close()
		return nil, err
	}
	cmd := &exec.Cmd{
		Path:       p.Argv[0],
		Args:       p.Argv,
		Env:        p.Env,
		Dir:        p.Dir,
		Stdin:      nil, // /dev/null
		Stdout:     outW,
		Stderr:     errW,
		ExtraFiles: []*os.File{script}, // becomes fd 3 in the child, without CLOEXEC
		SysProcAttr: &syscall.SysProcAttr{
			Setpgid:   true,
			Pdeathsig: syscall.SIGKILL,
		},
	}
	startErr := cmd.Start()
	outW.Close()
	errW.Close()
	copied := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(stdout, outR); outR.Close(); copied <- struct{}{} }()
	go func() { _, _ = io.Copy(stderr, errR); errR.Close(); copied <- struct{}{} }()
	if startErr != nil {
		<-copied
		<-copied
		// The reason only: the error names the interpreter's path, which
		// is the server's business, not the agent's.
		reason := startErr
		var pe *fs.PathError
		if errors.As(startErr, &pe) {
			reason = pe.Err
		}
		return &protocol.Result{ExitCode: 127, Stderr: []byte("could not start the interpreter: " + reason.Error())}, nil
	}
	pgid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	timer := time.NewTimer(p.Timeout)
	defer timer.Stop()
	timedOut := false
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		timedOut = true
	case <-ctx.Done():
		timedOut = true
	}
	if timedOut {
		_ = syscall.Kill(-pgid, syscall.SIGTERM)
		select {
		case waitErr = <-done:
		case <-time.After(KillGrace):
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			waitErr = <-done
		}
	}
	// Whatever the script left running in its group goes too, which also
	// closes the output pipes those processes held.
	_ = syscall.Kill(-pgid, syscall.SIGKILL)
	drain := time.After(2 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case <-copied:
		case <-drain:
			// A process outside the group still holds a pipe; stop reading.
			outR.Close()
			errR.Close()
			i = 2
		}
	}

	return &protocol.Result{
		ExitCode: exitCode(cmd, waitErr),
		Stdout:   stdout.Bytes(),
		Stderr:   stderr.Bytes(),
		TimedOut: timedOut, Truncated: stdout.Truncated() || stderr.Truncated(),
	}, nil
}

func exitCode(cmd *exec.Cmd, err error) int {
	if cmd.ProcessState == nil {
		return -1
	}
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	if _, ok := errors.AsType[*exec.ExitError](err); err != nil && !ok {
		return -1
	}
	return cmd.ProcessState.ExitCode()
}
