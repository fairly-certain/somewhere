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

// run owns the exit code so signal handling is torn down before the process
// leaves; calling os.Exit from main would skip the deferred stop.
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
		BinaryName:    cli.ResolveBinaryName(os.Args, "somewhere"),
	})
	if err := cli.ExecuteContext(ctx, cmd, args); err != nil {
		if !clierror.IsQuiet(err) {
			fmt.Fprintln(os.Stderr, err)
		}
		return clierror.ExitCode(err)
	}
	return 0
}
