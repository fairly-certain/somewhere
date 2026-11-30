package runtimecli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/spf13/cobra"
)

func newRuntimeVerifyKernel(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "verify-kernel DIRECTORY", Short: "Check a guest kernel bundle without booting it", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE:        func(cmd *cobra.Command, args []string) error { return reportRuntimeKernel(cmd, options, args[0]) },
	}
}

func reportRuntimeKernel(cmd *cobra.Command, options *globalOptions, directory string) error {
	report, err := runtimeimage.VerifyKernel(cmd.Context(), directory)
	if err != nil {
		return err
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, report)
	}
	if options.format == output.Quiet {
		return nil
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verified kernel bytes: %s\nKernel: %s; architecture: %s\nLive boot and application validation are still required.\n", report.ManifestSHA256, report.KernelRelease, report.Architecture)
	return err
}

func newRuntimeBuildKernel(options *globalOptions) *cobra.Command {
	var architecture, destination, source string
	command := &cobra.Command{
		Use: "build-kernel", Short: "Compile the pinned guest kernel on a native Linux Docker builder", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if runtime.GOOS != "linux" {
				return fmt.Errorf("guest kernel builds require a native Linux host")
			}
			directory, err := stageRuntimeRecipe("runtime/kernel")
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(directory) }()
			pins, err := assets.RuntimeBundle.ReadFile("runtime/image/pins.json")
			if err != nil {
				return err
			}
			osPins := filepath.Join(directory, "os-pins.json")
			if err := os.WriteFile(osPins, pins, 0o600); err != nil { //nolint:forbidigo // ok(files): writes os-pins.json into the staged kernel recipe directory
				return err
			}
			args := []string{filepath.Join(directory, "build.py"), "--arch", architecture, "--output", destination, "--os-pins", osPins}
			if source != "" {
				args = append(args, "--source-archive", source)
			}
			_, err = (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{Name: "python3", Args: args,
				Stdout: cmd.ErrOrStderr(), Stderr: cmd.ErrOrStderr()})
			if err != nil {
				return err
			}
			return reportRuntimeKernel(cmd, options, destination)
		},
	}
	command.Flags().StringVar(&architecture, "arch", runtime.GOARCH, "Native Linux builder architecture: amd64 or arm64")
	command.Flags().StringVar(&destination, "directory", "", "New private artifact directory (must not already exist)")
	command.Flags().StringVar(&source, "source-archive", "", "Reuse a local source archive after checking its complete SHA-256")
	if err := command.MarkFlagRequired("directory"); err != nil {
		panic(err)
	}
	return command
}
