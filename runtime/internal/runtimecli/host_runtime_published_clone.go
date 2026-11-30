package runtimecli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePublishedClone(options *globalOptions) *cobra.Command {
	var socket string
	var request machined.PublicationCloneRequest
	command := &cobra.Command{Use: "clone-application-base PUBLICATION-ID", Short: "Clone a specific published application's complete storage with fresh instance identity", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		request.PublicationID = args[0]
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.CloneApplicationBase(cmd.Context(), request)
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
		return output.Encode(cmd.OutOrStdout(), format, item)
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal request identity")
	command.Flags().StringVar(&request.Name, "name", "", "Destination machine name")
	command.Flags().Uint32Var(&request.CPUs, "cpus", 0, "Destination CPU limit")
	command.Flags().Uint32Var(&request.MemoryMiB, "memory-mib", 0, "Destination RAM limit in MiB")
	for _, flag := range []string{"request-id", "name", "cpus", "memory-mib"} {
		_ = command.MarkFlagRequired(flag)
	}
	return command
}
