package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePrepareIdentity(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "prepare-identity ID", Short: "Reserve a locked host account for a defined machine's jailed VMM", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			identity, err := client.PrepareHostIdentity(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, identity)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Reserved %s, UID %d, GID %d for %s. No VM has started.\n", identity.Name, identity.UID, identity.GID, identity.MachineID)
			return err
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func newRuntimeIdentities(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "identities", Short: "Read host account reservations without creating accounts or waking VMs", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			identities, err := client.HostIdentities(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, identities)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "MACHINE\tACCOUNT\tSTAGE\tUID\tGID\tERROR")
			for _, identity := range identities {
				_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%d\t%d\t%s\n", identity.MachineID, identity.Name, identity.Stage, identity.UID, identity.GID, identity.ErrorCode)
			}
			return writer.Flush()
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
