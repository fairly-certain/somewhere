package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeCheckpointExport(options *globalOptions, operation string) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: operation, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var value any
		var err error
		switch operation {
		case "persistent-storage":
			value, err = client.PersistentStorage(cmd.Context(), args[0])
		case "portable-exports":
			value, err = client.PortableExports(cmd.Context())
		case "review-checkpoint-export":
			value, err = client.ReviewCheckpointExport(cmd.Context(), args[0])
		case "export-checkpoint":
			value, err = client.ExportCheckpoint(cmd.Context(), args[0], request)
		case "review-storage-export":
			value, err = client.ReviewDiskGenerationExport(cmd.Context(), args[0])
		case "export-storage":
			value, err = client.ExportDiskGeneration(cmd.Context(), args[0], request)
		case "download-portable-export":
			value, err = client.DownloadPortableExport(cmd.Context(), args[0], args[1])
		default:
			return fmt.Errorf("unknown checkpoint export operation")
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, value)
		}
		if options.format == output.Quiet {
			return nil
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, value)
	}}
	switch operation {
	case "portable-exports":
		command.Args = cobra.NoArgs
		command.Short = "Read retained checkpoint export intent and results without starting work"
	case "persistent-storage":
		command.Use += " MACHINE"
		command.Args = cobra.ExactArgs(1)
		command.Short = "Account for the machine's runtime-managed persistent block devices"
	case "review-checkpoint-export", "review-storage-export":
		if operation == "review-storage-export" {
			command.Use += " GENERATION"
		} else {
			command.Use += " CHECKPOINT"
		}
		command.Args = cobra.ExactArgs(1)
		command.Short = "Review source identities and conservative portable export storage requirements"
	case "export-checkpoint", "export-storage":
		if operation == "export-storage" {
			command.Use += " GENERATION"
		} else {
			command.Use += " CHECKPOINT"
		}
		command.Args = cobra.ExactArgs(1)
		command.Short = "Export an immutable checkpoint and its boot bundles with durable retry identity"
		if operation == "export-storage" {
			command.Short = "Export every disk of a complete stopped generation with durable retry identity"
		}
		command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal export request identity")
		if err := command.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
	case "download-portable-export":
		command.Use += " EXPORT ARCHIVE"
		command.Args = cobra.ExactArgs(2)
		command.Short = "Receive a checked independent archive into a new private local file"
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
