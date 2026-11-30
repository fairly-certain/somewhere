package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeColdAction(options *globalOptions, stop bool) *cobra.Command {
	var socket, requestID string
	var force bool
	name, description := "start", "Prepare and cold-start a defined machine without repeating uncertain activation"
	if stop {
		name, description = "stop", "Cancel preparation or stop the selected cold machine generation"
	}
	command := &cobra.Command{Use: name + " ID", Short: description, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if stop {
			result, err := client.StopMachine(cmd.Context(), args[0], force)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Machine %s is stopped.\n", result.MachineID)
			return err
		}
		result, err := client.StartMachine(cmd.Context(), args[0], requestID)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Machine %s, boot %s: guest control is ready.\n", result.MachineID, result.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if stop {
		command.Flags().BoolVar(&force, "force", false, "Stop only the checked owned VM unit if guest shutdown is unavailable")
	} else {
		command.Flags().StringVar(&requestID, "request-id", "", "Stable 32-character hexadecimal ID for this boot intent")
		if err := command.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
	}
	return command
}
