package main

import (
	"context"
	"fmt"
	"os"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/cli"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
)

func main() {
	os.Exit(run())
}

// run delegates directly to the shared Somewhere CLI entrypoint while echoing
// "sw" (or "somewhere" if invoked via that name) in help and usage output.
func run() int {
	ctx, stop := cli.RunSignalContext(context.Background())
	defer stop()

	args := cli.RewriteShorthand(os.Args[1:])
	cmd := cli.NewRootCommand(cli.Dependencies{
		In:            os.Stdin,
		Out:           os.Stdout,
		ErrOut:        os.Stderr,
		MountRegistry: true,
		StartupArgs:   args,
		BinaryName:    cli.ResolveBinaryName(os.Args, "sw"),
	})
	if err := cli.ExecuteContext(ctx, cmd, args); err != nil {
		if !clierror.IsQuiet(err) {
			fmt.Fprintln(os.Stderr, err)
		}
		return clierror.ExitCode(err)
	}
	return 0
}
