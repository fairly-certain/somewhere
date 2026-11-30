package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeCanary(options *globalOptions, stop bool) *cobra.Command {
	var socket, requestID string
	var force, network bool
	use, short := "canary-start ID", "Start a defined bootstrap canary through a journalled independent VMM unit"
	if stop {
		use, short = "canary-stop ID", "Stop an owned bootstrap canary without deleting its disk"
	}
	command := &cobra.Command{Use: use, Short: short, Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var attempt machined.LaunchAttempt
		var err error
		if stop {
			attempt, err = client.StopBootstrapCanary(cmd.Context(), args[0], force)
		} else {
			attempt, err = client.StartBootstrapCanary(cmd.Context(), args[0], requestID, network)
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, attempt)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Bootstrap canary %s, attempt %s: %s. Guest boot ID %s, control ready %t, NIC attached %t.\nGuest connectivity and application qualification remain separate checks.\n", attempt.MachineID, attempt.ID, attempt.Stage, attempt.Process.GuestBootID, attempt.Process.ControlReady, attempt.Plan.Network != nil)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	if stop {
		command.Flags().BoolVar(&force, "force", false, "Force the owned unit to stop when a graceful guest reboot is unavailable")
	} else {
		command.Flags().BoolVar(&network, "network", false, "Attach the reserved NIC after read-only network prerequisite checks")
		command.Flags().StringVar(&requestID, "request-id", "", "Stable 32-character hexadecimal ID for this canary start intent")
		_ = command.MarkFlagRequired("request-id")
	}
	return command
}

func newRuntimeLaunches(options *globalOptions) *cobra.Command {
	var socket, machine string
	command := &cobra.Command{Use: "launches", Short: "Read durable canary attempts without waking or probing guests", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, _ []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		var items []machined.LaunchAttempt
		var err error
		if machine != "" {
			items, err = client.MachineLaunches(cmd.Context(), machine)
		} else {
			items, err = client.Launches(cmd.Context())
		}
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
		_, _ = fmt.Fprintln(writer, "MACHINE\tATTEMPT\tSTAGE\tDESIRED\tPID\tERROR")
		for _, attempt := range items {
			_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%d\t%s\n", attempt.MachineID, attempt.ID, attempt.Stage, attempt.Desired, attempt.Process.PID, attempt.ErrorCode)
		}
		return writer.Flush()
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&machine, "machine", "", "Read only this machine ID's launch attempts")
	return command
}
