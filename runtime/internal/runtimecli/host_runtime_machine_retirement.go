package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeMachineRetirements(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "machine-retirements", Short: "Read terminal machine retirement history without changing resources", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.MachineRetirements(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s retired\n", item.ID, item.Machine.ID, item.Machine.Spec.Name); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}
func newRuntimeRetireMachine(options *globalOptions) *cobra.Command {
	var socket, request string
	command := &cobra.Command{Use: "retire-machine ACCOUNT-CLEANUP-ID", Short: "Commit checked terminal retirement and release the machine name and numeric reservations", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.RetireMachine(cmd.Context(), args[0], request)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Retired %s (%s). Active name and numeric reservations released; recovery history retained.\n", item.Machine.Spec.Name, item.Machine.ID)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this terminal retirement")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
