// Command airlock-runner runs one approved script or built-in tool on the
// server it was uploaded to. It reads one JSON request on stdin and writes
// one JSON response on stdout. airlockd
// starts it over SSH; it has no other interface.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jlrickert/airlock/internal/runner"
)

// version is set with -ldflags "-X main.version=…" (scripts/release.sh).
var version = "dev"

func main() {
	home := runner.HomeDir()
	runner.CleanupEphemeral(home)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer stop()

	cfg := runner.Config{Home: home, Version: version}
	if err := runner.Serve(ctx, os.Stdin, os.Stdout, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "airlock-runner:", err)
		os.Exit(1)
	}
}
