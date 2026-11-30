package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeBuilderCapture(options *globalOptions, inspect bool) *cobra.Command {
	var socket, layout string
	use, short, args := "capture-builder-seal RESERVATION-ID", "Capture a prepared stopped builder after checking clean exit and filesystem metadata", cobra.ExactArgs(1)
	if inspect {
		use, short, args = "builder-captures", "Read retained immutable builder captures without starting or changing a VM", cobra.NoArgs
	}
	command := &cobra.Command{Use: use, Short: short, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if inspect {
			items, err := client.BuilderSealCaptures(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				source := "checkpoint " + item.CheckpointID
				if item.Complete != nil {
					source = "complete generation " + item.Complete.GenerationID
				}
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n", item.ReservationID, item.Stage, source); err != nil {
					return err
				}
			}
			return nil
		}
		var item machined.BuilderSealCapture
		var err error
		if layout != "" {
			item, err = client.CaptureCompleteBuilderSeal(cmd.Context(), args[0], layout)
		} else {
			item, err = client.CaptureBuilderSeal(cmd.Context(), args[0])
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Builder capture for %s: %s. Application-base verification remains pending.\n", item.ReservationID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !inspect {
		command.Flags().StringVar(&layout, "storage-layout-id", "", "Expected complete layout from the held preparation")
	}
	return command
}
