package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePrepareDataVolume(options *globalOptions) *cobra.Command {
	var socket string
	var request machined.DataVolumeRequest
	command := &cobra.Command{Use: "prepare-data-volume MACHINE-ID", Short: "Stage an owned, unformatted data volume; guest attachment remains unavailable", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			volume, err := client.PrepareDataVolume(cmd.Context(), args[0], request)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, volume)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Staged data volume %s for %s, %d bytes. The volume is unformatted. Guest start remains excluded until complete storage layouts are supported.\n", volume.ID, volume.MachineID, volume.CapacityBytes)
			return err
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&request.RequestID, "request-id", "", "Stable 32-character hexadecimal ID for safe retries")
	command.Flags().StringVar(&request.Key, "key", "", "Machine-local volume key other than root")
	command.Flags().Int64Var(&request.CapacityBytes, "bytes", 0, "Volume capacity in bytes, a positive multiple of 16384")
	for _, flag := range []string{"request-id", "key", "bytes"} {
		if err := command.MarkFlagRequired(flag); err != nil {
			panic(err)
		}
	}
	return command
}

func newRuntimeDataVolumes(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "data-volumes", Short: "Read retained data-volume staging records without changing guests or storage", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			volumes, err := client.DataVolumes(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, volumes)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "MACHINE\tID\tKEY\tSTAGE\tCAPACITY BYTES\tGUID\tERROR")
			for _, v := range volumes {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", v.MachineID, v.ID, v.Key, v.Stage, v.CapacityBytes, v.GUID, v.ErrorCode)
			}
			return writer.Flush()
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
