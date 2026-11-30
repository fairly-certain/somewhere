package runtimecli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/spf13/cobra"
	"golang.org/x/sys/unix"
)

func newRuntimeSealingInputs(options *globalOptions, inspect bool) *cobra.Command {
	var approved, resultPath, directory string
	use, description := "prepare-base-seal-inputs DATA-PLAN", "Freeze completed data metadata for later application-base sealing"
	if inspect {
		use, description = "verify-base-seal-inputs DIRECTORY", "Inspect approved application-base sealing metadata"
	}
	command := &cobra.Command{Use: use, Short: description, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		source, err := filepath.Abs(args[0])
		if err != nil {
			return err
		}
		var prepared baseinputs.PreparedSealing
		if inspect {
			prepared, err = baseinputs.LoadSealingInputs(cmd.Context(), source, approved)
		} else {
			data, loadErr := baseinputs.LoadData(cmd.Context(), source, approved)
			if loadErr != nil {
				return loadErr
			}
			file, openErr := os.OpenFile(resultPath, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
			if openErr != nil {
				return openErr
			}
			info, statErr := file.Stat()
			if statErr != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				_ = file.Close()
				return errors.New("completed data receipt must be a bounded regular file")
			}
			receipt, readErr := io.ReadAll(io.LimitReader(file, 1<<20+1))
			closeErr := file.Close()
			if err := errors.Join(readErr, closeErr); err != nil {
				return err
			}
			destination, pathErr := filepath.Abs(directory)
			if pathErr != nil {
				return pathErr
			}
			prepared, err = baseinputs.PrepareSealingInputs(cmd.Context(), destination, data, receipt)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, prepared)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Approved sealing inputs %s for %s. Current data inspection and capture evidence remain required.\n", prepared.SHA256, prepared.Plan.Data.Plan.Build.Plan.Spec.Target.URLHost)
		return err
	}}
	command.Flags().StringVar(&approved, "sha256", "", "Approved SHA-256 of the selected input plan")
	_ = command.MarkFlagRequired("sha256")
	if !inspect {
		command.Flags().StringVar(&resultPath, "result", "", "Canonical completed data-result JSON")
		command.Flags().StringVar(&directory, "directory", "", "Private sealing-input directory")
		_ = command.MarkFlagRequired("result")
		_ = command.MarkFlagRequired("directory")
	}
	return command
}
