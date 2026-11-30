package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeRootCheckpoints(options *globalOptions, create bool) *cobra.Command {
	var socket, request string
	name, description, args := "root-checkpoints", "Read retained disk checkpoints without probing or waking guests", cobra.NoArgs
	if create {
		name, description, args = "checkpoint-root ID", "Checkpoint a stopped root disk with durable retry identity", cobra.ExactArgs(1)
	}
	command := &cobra.Command{Use: name, Short: description, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var items []machined.RootCheckpoint
		if create {
			item, err := client.CheckpointRoot(cmd.Context(), args[0], request)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, item)
			}
			items = []machined.RootCheckpoint{item}
		} else {
			var err error
			items, err = client.RootCheckpoints(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
		}
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(writer, "MACHINE\tCHECKPOINT\tSTAGE\tROOT GUID\tSNAPSHOT GUID\tERROR")
		for _, item := range items {
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", item.Machine.Spec.Name, item.ID, item.Stage, item.Root.GUID, item.SnapshotGUID, item.ErrorCode)
		}
		return writer.Flush()
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	if create {
		command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal checkpoint intent ID")
		if err := command.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
	}
	return command
}
