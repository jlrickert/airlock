// Command airlock-runner runs one approved script or built-in tool on the
// server it was uploaded to. It reads one JSON request on stdin and writes
// one JSON response on stdout. Started as "airlock-runner stream" it runs a
// stream script instead, with its stdin and stdout as the stream; as
// "airlock-runner relay" it joins the lanes of striped tunnels. airlockd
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

// version is set with -ldflags "-X main.version=…" (scripts/runners.sh).
var version = "dev"

func main() {
	home := runner.HomeDir()
	runner.CleanupEphemeral(home)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT)
	defer stop()

	cfg := runner.Config{Home: home, Version: version}
	if len(os.Args) == 2 && os.Args[1] == "relay" {
		// Joins a striped tunnel's lanes until stdin ends.
		if err := runner.ServeRelay(ctx, os.Stdin, os.Stdout, home); err != nil {
			fmt.Fprintln(os.Stderr, "airlock-runner:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "stream" {
		// A stream script: the rest of stdin, and stdout, are its own.
		code := runner.ServeStream(ctx, os.Stdin, os.Stdout, os.Stderr, cfg)
		stop()
		os.Exit(code)
	}
	if err := runner.Serve(ctx, os.Stdin, os.Stdout, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "airlock-runner:", err)
		os.Exit(1)
	}
}
