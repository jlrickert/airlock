package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/jlrickert/airlock/internal/client"
	"github.com/jlrickert/airlock/internal/wire"
)

func shellCmd(a *App) *cobra.Command {
	var tokenName string
	var forceTTY, noTTY bool
	c := &cobra.Command{
		Use:   "shell NAME [-- COMMAND...]",
		Short: "Open a shell or run a command on a connection that allows shells (recorded)",
		Long: "Opens a login shell on the connection's server, or runs COMMAND there, through airlockd over HTTPS. " +
			"The connection must allow shells (airlock connection update NAME --allow-shell). With your session, " +
			"each shell is approved once with your passkey (when approval is on); with --token-name NAME, that saved agent " +
			"token must allow shells (airlock token update NAME --shell). Every session is recorded, including what " +
			"you type. COMMAND's words are joined with spaces and run by the account's " +
			"shell, as ssh does; quote it as one word to keep pipes and quotes for the server.",
		Args: func(cmd *cobra.Command, args []string) error {
			dash := cmd.ArgsLenAtDash()
			if len(args) == 0 || dash == 0 {
				return usagef("a connection name is required")
			}
			if (dash < 0 && len(args) > 1) || dash > 1 {
				return usagef("put the command after --, e.g. airlock shell %s -- uptime", args[0])
			}
			if !resourceNameRe.MatchString(args[0]) {
				return usagef("connection name %q must match %s", args[0], resourceNameRe)
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if forceTTY && noTTY {
				return usagef("-t and -T are exclusive")
			}
			name, command := args[0], strings.Join(args[1:], " ")
			ctx := cmd.Context()
			srv, bearer, err := a.shellCredential(ctx, tokenName, name)
			if err != nil {
				return err
			}
			req := wire.ShellOpen{Command: command, Env: map[string]string{}}
			for _, k := range []string{"LANG", "LC_ALL", "LC_CTYPE", "COLORTERM"} {
				if v := a.RT.Get(k); v != "" {
					req.Env[k] = v
				}
			}
			stdinTTY := a.InFile != nil && term.IsTerminal(int(a.InFile.Fd()))
			stdoutTTY := a.OutFile != nil && term.IsTerminal(int(a.OutFile.Fd()))
			req.PTY = forceTTY || (!noTTY && command == "" && stdinTTY && stdoutTTY)
			if req.PTY {
				req.Term = a.RT.Get("TERM")
				if a.OutFile != nil {
					if w, h, err := term.GetSize(int(a.OutFile.Fd())); err == nil {
						req.Cols, req.Rows = w, h
					}
				}
			}
			nc, err := srv.DialShell(ctx, bearer, name, req)
			if err != nil {
				return err
			}
			defer func() { _ = nc.Close() }()
			if req.PTY && stdinTTY {
				old, err := term.MakeRaw(int(a.InFile.Fd()))
				if err == nil {
					defer func() { _ = term.Restore(int(a.InFile.Fd()), old) }()
				}
			}
			x, err := a.pumpShell(ctx, nc, req.PTY)
			if err != nil {
				return err
			}
			if x.Reason != wire.ShellExited {
				fmt.Fprintf(a.Err, "\r\nairlock: the session ended (%s)\r\n", x.Reason)
			}
			switch {
			case x.Signal != "":
				return &ExitErr{Code: 255, Err: errQuiet}
			case x.Code != 0:
				return &ExitErr{Code: x.Code, Err: errQuiet}
			}
			return nil
		},
	}
	f := c.Flags()
	f.StringVar(&tokenName, "token-name", "", "use this saved agent token instead of the session")
	f.BoolVarP(&forceTTY, "tty", "t", false, "ask for a terminal even with a command")
	f.BoolVarP(&noTTY, "no-tty", "T", false, "never ask for a terminal")
	return c
}

// shellCredential picks a saved agent token, or asks the gateway
// for a single-use shell grant with the logged-in session (approved with
// the passkey when approval is on). Without --token-name and without a
// session it uses the saved token airlock use chose.
func (a *App) shellCredential(ctx context.Context, tokenName, name string) (*client.Client, string, error) {
	p, ok, err := a.fallbackSaved(tokenName)
	if err != nil {
		return nil, "", err
	}
	if ok {
		return client.New(p.Server, ""), p.Token, nil
	}
	c, err := a.client()
	if err != nil {
		return nil, "", err
	}
	var g wire.ShellGrant
	if err := c.Do(ctx, "POST", "/shells", wire.ShellRequest{Connection: name}, &g); err != nil {
		return nil, "", err
	}
	return c, g.Secret, nil
}

// pumpShell carries stdin, output, resizes and Ctrl-C until the exit frame.
func (a *App) pumpShell(ctx context.Context, nc net.Conn, pty bool) (wire.ShellExit, error) {
	fw := &wire.FrameWriter{W: nc}
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, err := a.In.Read(buf)
			if n > 0 {
				if fw.Frame(wire.FrameStdin, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				_ = fw.Frame(wire.FrameEOF, nil)
				return
			}
		}
	}()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if pty && a.OutFile != nil {
		watchResize(ctx, func() {
			if w, h, err := term.GetSize(int(a.OutFile.Fd())); err == nil {
				_ = fw.JSON(wire.FrameResize, wire.TermSize{Cols: w, Rows: h})
			}
		})
	} else {
		// Without a terminal, Ctrl-C goes to the remote command.
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		defer signal.Stop(sig)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-sig:
					_ = fw.Frame(wire.FrameSignal, []byte("INT"))
				}
			}
		}()
	}
	br := bufio.NewReaderSize(nc, 64<<10)
	for {
		t, p, err := wire.ReadFrame(br)
		if err != nil {
			return wire.ShellExit{}, fmt.Errorf("the session was cut off: %w", err)
		}
		switch t {
		case wire.FrameStdout:
			_, _ = a.Out.Write(p)
		case wire.FrameStderr:
			_, _ = a.Err.Write(p)
		case wire.FrameExit:
			var x wire.ShellExit
			if err := json.Unmarshal(p, &x); err != nil {
				return x, err
			}
			return x, nil
		}
	}
}
