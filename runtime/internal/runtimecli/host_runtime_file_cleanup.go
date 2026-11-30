package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeFileCleanups(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "file-cleanups", Short: "Read checked unit and jail cleanup progress without changing machines", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.FileCleanups(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s checked generations %d\n", item.ID, item.MachineID, item.Stage, len(item.Completed)); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeCleanupFiles(options *globalOptions) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: "cleanup-machine-files RETIREMENT-ID", Short: "Remove reviewed inactive saved memory, units and jail files; retain diagnostics and other resources", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.CleanupMachineFiles(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "File cleanup %s: %s. Diagnostics, disks, accounts and network allocations remain retained.\n", item.ID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this file cleanup")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
