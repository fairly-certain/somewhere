package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func main() {
	os.Exit(run())
}

// run owns the exit code so signal handling is torn down before the process
// leaves; calling os.Exit from main would skip the deferred stop.
func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := cli.NewRootCommand(cli.Dependencies{
		In:            os.Stdin,
		Out:           os.Stdout,
		ErrOut:        os.Stderr,
		MountRegistry: true,
		BinaryName:    cli.ResolveBinaryName(os.Args, "somewhere"),
	})
	cmd.SetArgs(cli.RewriteShorthand(os.Args[1:]))
	if err := cmd.ExecuteContext(ctx); err != nil {
		if !clierror.IsQuiet(err) {
			fmt.Fprintln(os.Stderr, err)
		}
		return clierror.ExitCode(err)
	}
	return 0
}
