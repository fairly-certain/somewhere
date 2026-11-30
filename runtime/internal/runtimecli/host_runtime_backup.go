package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/spf13/cobra"
)

func newRuntimePortableBackup(options *globalOptions, operation string) *cobra.Command {
	var expected string
	command := &cobra.Command{
		Use:         operation,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			var result runtimebackup.Receipt
			var err error
			switch operation {
			case "pack-portable-backup":
				result, err = runtimebackup.Export(cmd.Context(), args[0], args[1])
			case "verify-portable-backup":
				result, err = runtimebackup.Verify(cmd.Context(), args[0], expected)
			case "unpack-portable-backup":
				result, err = runtimebackup.Extract(cmd.Context(), args[0], expected, args[1])
			default:
				return fmt.Errorf("unknown portable backup operation")
			}
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			if options.format == output.Quiet {
				return nil
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Checked portable archive: %s (%d bytes)\nMachine and application recovery still require a runtime restore and boot check.\n", result.ArchiveSHA256, result.ArchiveBytes)
			return err
		},
	}
	switch operation {
	case "pack-portable-backup":
		command.Use += " DIRECTORY ARCHIVE"
		command.Short = "Package declared artifact bundles and raw disks from private immutable staging"
		command.Args = cobra.ExactArgs(2)
	case "verify-portable-backup", "unpack-portable-backup":
		command.Use += " ARCHIVE"
		command.Short = "Check a portable archive against its independently retained SHA-256"
		command.Args = cobra.ExactArgs(1)
		if operation == "unpack-portable-backup" {
			command.Use += " DIRECTORY"
			command.Short = "Extract checked files into a new private directory without registering a VM"
			command.Args = cobra.ExactArgs(2)
		}
		command.Flags().StringVar(&expected, "sha256", "", "Independently retained full archive SHA-256")
		if err := command.MarkFlagRequired("sha256"); err != nil {
			panic(err)
		}
	}
	return command
}
