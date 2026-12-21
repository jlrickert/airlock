// Command airlock manages an airlock gateway. See airlock --help.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/jlrickert/cli-toolkit/toolkit"

	"github.com/jlrickert/airlock/internal/cli"
)

// version is set with -ldflags "-X main.version=…" (scripts/release.sh).
var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	toolkit.DefaultEditor = "vi"
	rt, err := toolkit.NewOsRuntime()
	if err != nil {
		fmt.Fprintln(os.Stderr, "airlock:", err)
		os.Exit(cli.ExitError)
	}
	a := &cli.App{Version: version, RT: rt, In: os.Stdin, Out: os.Stdout, Err: os.Stderr, InFile: os.Stdin, OutFile: os.Stdout}
	code := cli.Run(ctx, a, os.Args[1:])
	stop()
	os.Exit(code)
}
