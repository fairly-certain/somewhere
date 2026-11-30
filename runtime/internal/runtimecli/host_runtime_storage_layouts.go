package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePublishStorageLayout(options *globalOptions) *cobra.Command {
	var socket string
	var request machined.StorageLayoutRequest
	command := &cobra.Command{Use: "publish-storage-layout MACHINE-ID", Short: "Publish a complete ordered storage selection", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			layout, err := client.PublishStorageLayout(cmd.Context(), args[0], request)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, layout)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Published storage layout %s for %s with %d volumes.\n", layout.ID, layout.MachineID, len(layout.Storage.Volumes))
			return err
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal ID for publication retries")
	command.Flags().StringVar(&request.ExpectedLayoutID, "expected-layout", "", "Expected selected layout ID; empty requires no existing selection")
	command.Flags().StringSliceVar(&request.DataVolumeIDs, "data-volume", nil, "All owned data-volume IDs in attachment order; omit only for a root-only machine")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}

func newRuntimeStorageHead(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "storage-head MACHINE-ID", Short: "Read the selected storage layout without inspecting or changing devices", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			head, err := client.StorageHead(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, head)
			}
			if head.Layout == nil {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "No storage layout is selected.")
			} else {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Selected storage layout %s with %d volumes.\n", head.Layout.ID, len(head.Layout.Storage.Volumes))
			}
			return err
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeStorageLayouts(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "storage-layouts", Short: "Read immutable storage layout history without inspecting or changing devices", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := client.StorageLayouts(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "MACHINE\tID\tPREVIOUS\tVOLUMES")
			for _, p := range items {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%d\n", p.MachineID, p.ID, p.PreviousLayoutID, len(p.Storage.Volumes))
			}
			return writer.Flush()
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
