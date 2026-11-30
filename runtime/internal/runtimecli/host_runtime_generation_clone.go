package runtimecli

import (
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeGenerationClone(options *globalOptions, list bool) *cobra.Command {
	var socket, name, request string
	var cpus, memory uint32
	cmd := &cobra.Command{Use: "clone-disk-generation GENERATION", Short: "Clone every disk through isolated identity and storage checks", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}}
	if list {
		cmd.Use, cmd.Short, cmd.Args = "generation-clones", "Read this user's complete-generation clone records", cobra.NoArgs
	} else {
		cmd.Flags().StringVar(&name, "name", "", "New destination machine name")
		cmd.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal request identity")
		cmd.Flags().Uint32Var(&cpus, "cpus", 2, "Destination CPU limit")
		cmd.Flags().Uint32Var(&memory, "memory-mib", 512, "Destination RAM limit in MiB")
		for _, flag := range []string{"name", "request-id"} {
			if err := cmd.MarkFlagRequired(flag); err != nil {
				panic(err)
			}
		}
	}
	cmd.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var value any
		var err error
		if list {
			value, err = client.GenerationClones(cmd.Context())
		} else {
			value, err = client.CloneDiskGeneration(cmd.Context(), machined.GenerationCloneRequest{GenerationID: args[0], RequestID: request, Name: name, CPUs: cpus, MemoryMiB: memory})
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
	return cmd
}
