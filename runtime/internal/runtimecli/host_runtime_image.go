package runtimecli

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/assets"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
	"github.com/spf13/cobra"
)

func newRuntimeVerifyImage(options *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use: "verify-image DIRECTORY", Short: "Check bootstrap artifact integrity without booting or mounting it", Args: cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			return reportRuntimeImage(cmd, options, args[0])
		},
	}
}

func reportRuntimeImage(cmd *cobra.Command, options *globalOptions, directory string) error {
	report, err := runtimeimage.Verify(cmd.Context(), directory)
	if err != nil {
		return err
	}
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, report)
	}
	if options.format == output.Quiet {
		return nil
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Verified bootstrap bytes: %s\nArchitecture: %s; guest user: %s\nLive boot verification is still required.\n", report.ManifestSHA256, report.Architecture, report.GuestUser)
	return err
}

func newRuntimeBuildImage(options *globalOptions) *cobra.Command {
	var forge, agent, username, architecture, destination string
	command := &cobra.Command{
		Use: "build-image", Short: "Build a pinned Ubuntu bootstrap image using a native Linux Docker builder", Args: cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if runtime.GOOS != "linux" {
				return fmt.Errorf("bootstrap image builds require a native Linux host")
			}
			directory, err := stageRuntimeImage()
			if err != nil {
				return err
			}
			defer func() { _ = os.RemoveAll(directory) }()
			verifier, err := os.Executable()
			if err != nil {
				return err
			}
			_, err = (runner.ExecRunner{}).Run(cmd.Context(), runner.Command{
				Name: "python3", Args: []string{filepath.Join(directory, "build.py"), "--somewhere", forge, "--agent", agent,
					"--verifier", verifier, "--units", directory, "--guest-user", username, "--arch", architecture, "--output", destination},
				Stdout: cmd.ErrOrStderr(), Stderr: cmd.ErrOrStderr(),
			})
			if err != nil {
				return err
			}
			bundle, err := runtimeimage.ReadBundle(destination, runtimeimage.ImageKind)
			if err != nil {
				return err
			}
			if _, err := bundle.ReviewReusableImage(); err != nil {
				return err
			}
			return reportRuntimeImage(cmd, options, destination)
		},
	}
	command.Flags().StringVar(&forge, "forge", "", "Linux sw-machined binary supplying the guest file receivers")
	command.Flags().StringVar(&agent, "agent", "", "Linux guest control agent binary")
	command.Flags().StringVar(&username, "guest-user", "", "Non-root guest login name (uid 1000)")
	command.Flags().StringVar(&architecture, "arch", runtime.GOARCH, "Native Linux builder architecture: amd64 or arm64")
	command.Flags().StringVar(&destination, "directory", "", "New private output directory (must not already exist)")
	for _, name := range []string{"forge", "agent", "guest-user", "directory"} {
		if err := command.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	return command
}

func stageRuntimeImage() (string, error) {
	directory, err := stageRuntimeRecipe("runtime/image")
	if err != nil {
		return "", err
	}
	data, err := assets.ProvisionBundle.ReadFile("provision/guest/sw-guestd.service")
	if err == nil {
		err = os.WriteFile(filepath.Join(directory, "sw-guestd.service"), data, 0o600) //nolint:forbidigo // ok(files): stages the sw-guestd unit in a fresh temporary directory
	}
	if err != nil {
		_ = os.RemoveAll(directory)
		return "", err
	}
	return directory, nil
}

func stageRuntimeRecipe(source string) (string, error) {
	directory, err := os.MkdirTemp("", "forge-image-recipe-")
	if err != nil {
		return "", err
	}
	err = fs.WalkDir(assets.RuntimeBundle, source, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return walkErr
		}
		data, err := assets.RuntimeBundle.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(directory, entry.Name()), data, 0o600) //nolint:forbidigo // ok(files): stages a runtime recipe file in a fresh temporary directory
	})
	if err != nil {
		_ = os.RemoveAll(directory)
		return "", err
	}
	return directory, nil
}
