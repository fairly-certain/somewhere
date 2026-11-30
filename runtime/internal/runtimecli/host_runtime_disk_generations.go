package runtimecli

import (
	"fmt"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
	"text/tabwriter"
)

func newRuntimeCheckpointStorage(options *globalOptions) *cobra.Command {
	var socket string
	var request machined.DiskGenerationRequest
	command := &cobra.Command{Use: "checkpoint-storage MACHINE-ID", Short: "Checkpoint every disk in a selected layout after positive source inactivity", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		p, err := client.CheckpointStorage(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, p)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Created disk generation %s for %s with %d snapshots. RAM state is not included.\n", p.ID, p.Machine.ID, len(p.Snapshots))
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal ID for unchanged retries")
	command.Flags().StringVar(&request.LayoutID, "layout", "", "Expected selected complete storage layout ID")
	for _, flag := range []string{"request-id", "layout"} {
		if err := command.MarkFlagRequired(flag); err != nil {
			panic(err)
		}
	}
	return command
}
func newRuntimeGenerationLiveness(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "generation-liveness", Short: "Check that each disk generation's recorded volumes and snapshots still exist, without effects", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.GenerationLiveness(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(writer, "ID\tMACHINE\tSTAGE\tLIVE\tPUBLICATION\tPROBLEM")
		for _, g := range items {
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%t\t%s\t%s\n", g.GenerationID, g.MachineID, g.Stage, g.Live, g.PublicationID, g.Problem())
		}
		return writer.Flush()
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeDiskGenerations(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "disk-generations", Short: "Read complete and partial disk-generation history without native effects", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.DiskGenerations(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(writer, "MACHINE\tID\tLAYOUT\tSTAGE\tDISKS\tERROR")
		for _, p := range items {
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d\t%s\n", p.Machine.ID, p.ID, p.Layout.ID, p.Stage, len(p.Snapshots), p.ErrorCode)
		}
		return writer.Flush()
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
