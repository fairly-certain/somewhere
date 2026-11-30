package runtimecli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePortableImport(options *globalOptions, list bool) *cobra.Command {
	var socket, request, sha string
	command := &cobra.Command{Use: "import-portable-backup ARCHIVE", Short: "Retain a checked portable archive in the runtime without creating a VM", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}}
	if list {
		command.Use, command.Short, command.Args = "portable-imports", "Read this local user's retained portable archive imports", cobra.NoArgs
	} else {
		command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal import request identity")
		command.Flags().StringVar(&sha, "sha256", "", "Independently retained full archive SHA-256")
		for _, flag := range []string{"request-id", "sha256"} {
			if err := command.MarkFlagRequired(flag); err != nil {
				panic(err)
			}
		}
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.RunE = func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var value any
		var err error
		if list {
			value, err = client.PortableImports(cmd.Context())
		} else {
			value, err = client.ImportPortableBackup(cmd.Context(), args[0], sha, request)
		}
		if err != nil {
			return err
		}
		if options.format == output.Quiet {
			return nil
		}
		format := options.format
		if !structured(format) {
			format = output.JSON
		}
		return output.Encode(cmd.OutOrStdout(), format, value)
	}
	return command
}
