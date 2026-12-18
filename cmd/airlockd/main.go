// Command airlockd is the airlock gateway. See airlockd --help.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jlrickert/airlock/internal/daemon"
)

// version is set at build time.
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	cmd := daemon.NewCommand(version, daemon.IO{In: os.Stdin, Out: os.Stdout, Err: os.Stderr, InFile: os.Stdin})
	if err := cmd.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "airlockd:", err)
		var ue *daemon.UsageError
		if errors.As(err, &ue) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}
