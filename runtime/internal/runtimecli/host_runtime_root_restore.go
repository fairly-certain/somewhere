package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeRestoreRoot(options *globalOptions) *cobra.Command {
	var socket, checkpoint, request string
	var apply bool
	command := &cobra.Command{Use: "restore-root ID", Short: "Review or restore a stopped root while preserving its current contents", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if apply {
			item, err := client.RestoreRoot(cmd.Context(), args[0], checkpoint, request)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, item)
			}
			return printRootRestores(cmd, []machined.RootRestore{item})
		}
		item, err := client.ReviewRootRestore(cmd.Context(), args[0], checkpoint)
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, item)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Machine: %s\nRoot GUID: %s\nSource checkpoint: %s\nCapacity: %d bytes\nRequired pool free: %d bytes\nRequired host free: %d bytes\nApply preserves the current root in another checkpoint before copying.\n", item.Machine.Spec.Name, item.Root.GUID, item.Source.ID, item.Root.CapacityBytes, item.RequiredPoolFreeBytes, item.RequiredHostFreeBytes)
		return err
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	command.Flags().StringVar(&checkpoint, "checkpoint", "", "Ready checkpoint belonging to this root")
	command.Flags().StringVar(&request, "request-id", "", "Stable 32-character hexadecimal restore intent ID")
	command.Flags().BoolVar(&apply, "apply", false, "Preserve current contents, restore selected checkpoint and verify every byte")
	for _, name := range []string{"checkpoint", "request-id"} {
		if err := command.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
	return command
}

func newRuntimeRootRestores(options *globalOptions, abandon bool) *cobra.Command {
	var socket string
	name, description, args := "root-restores", "Read retained root restoration operations", cobra.NoArgs
	if abandon {
		name, description, args = "abandon-root-restore ID", "Abandon a root restoration only before any copy intent", cobra.ExactArgs(1)
	}
	command := &cobra.Command{Use: name, Short: description, Args: args, Annotations: map[string]string{skipConfigAnnotation: "true"}, RunE: func(cmd *cobra.Command, args []string) error {
		client := machined.NewClient(socket)
		defer client.Close()
		if abandon {
			item, err := client.AbandonRootRestore(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, item)
			}
			return printRootRestores(cmd, []machined.RootRestore{item})
		}
		items, err := client.RootRestores(cmd.Context())
		if err != nil {
			return err
		}
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, items)
		}
		return printRootRestores(cmd, items)
	}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}

func printRootRestores(cmd *cobra.Command, items []machined.RootRestore) error {
	writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(writer, "MACHINE\tRESTORE\tSTAGE\tSOURCE\tPRESERVED\tERROR")
	for _, item := range items {
		_, _ = fmt.Fprintf(writer, "%s\t%s\t%s\t%s\t%s\t%s\n", item.Machine.Spec.Name, item.ID, item.Stage, item.Source.ID, item.PreservationCheckpointID, item.ErrorCode)
	}
	return writer.Flush()
}
