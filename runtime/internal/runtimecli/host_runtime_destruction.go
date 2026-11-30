package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeDestructionReservations(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "destruction-reservations", Short: "Read destruction reservations without changing guests or resources", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.DestructionReservations(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s\n", item.ID, item.Machine.Spec.Name, item.Stage); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeDestructionAction(options *globalOptions, abandon bool) *cobra.Command {
	var socket, request string
	use, short := "reserve-destruction MACHINE-ID", "Reserve destruction and permanently revoke any held saved state"
	if abandon {
		use, short = "abandon-destruction-reservation RESERVATION-ID", "Release destruction preparation exclusion; all names and resources remain reserved"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var item machined.MachineDestructionReservation
		var err error
		if abandon {
			item, err = client.AbandonMachineDestruction(cmd.Context(), args[0])
		} else {
			item, err = client.ReserveMachineDestruction(cmd.Context(), args[0], request)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Destruction reservation %s: %s. No guest stop or resource deletion performed.\n", item.ID, item.Stage)
		if err != nil {
			return err
		}
		if !abandon && item.Stage == "held" {
			_, err = fmt.Fprintln(cmd.OutOrStdout(), "Any held saved state is permanently committed to destruction and cannot be resumed.")
		}
		return err
	}}
	if !abandon {
		command.Long = "Reserve destruction without stopping a guest or removing its files. If capture or restoration holds saved state, this permanently commits that state to destruction. The reservation cannot then be abandoned and the saved state cannot be resumed."
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	if !abandon {
		command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this destruction reservation")
		if err := command.MarkFlagRequired("request-id"); err != nil {
			panic(err)
		}
	}
	return command
}
