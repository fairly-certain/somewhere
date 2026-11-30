package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeProcessRetirements(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "process-retirements", Short: "Read irreversible destruction process phases without changing machines", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		items, err := client.ProcessRetirements(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		for _, item := range items {
			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s %s checked generations %d\n", item.ID, item.MachineID, item.Stage, len(item.Proofs)); err != nil {
				return err
			}
		}
		return nil
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeRetireProcesses(options *globalOptions) *cobra.Command {
	var socket, request string
	var force bool
	command := &cobra.Command{Use: "retire-machine-processes RESERVATION-ID", Short: "Start irreversible destruction by stopping and checking owned VMM generations; retain all resources", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		item, err := client.RetireMachineProcesses(cmd.Context(), args[0], request, force)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Process retirement %s: %s. Destruction exclusion is permanent; resources remain reserved.\n", item.ID, item.Stage)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal ID for this irreversible process phase")
	command.Flags().BoolVar(&force, "force", false, "Stop only matched owned units when graceful guest shutdown is unavailable")
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}
