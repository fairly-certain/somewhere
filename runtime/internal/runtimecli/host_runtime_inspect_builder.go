package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeInspectBuilder(options *globalOptions) *cobra.Command {
	var socket string
	var quit bool
	command := &cobra.Command{Use: "inspect-builder MACHINE-ID", Short: "Read a running protected builder's processes, jobs, locks and journal tail through one fixed read-only command", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		result, err := client.InspectBuilder(cmd.Context(), args[0], quit)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, result)
		}
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Builder %s attempt %s boot %s; exit %d; truncated: %t\n", result.MachineID, result.AttemptID, result.GuestBootID, result.ExitCode, result.Truncated); err != nil {
			return err
		}
		return writeBootText(cmd.OutOrStdout(), []byte(result.Text))
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().BoolVar(&quit, "quit-stuck-program", false, "Send SIGQUIT to a stuck base program first so its goroutines reach the runtime journal; the program ends and its stage stays retained")
	return command
}
