package runtimecli

import (
	"fmt"
	"text/tabwriter"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimePrepareDisk(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "prepare-disk ID", Short: "Prepare an independent writable root for a defined bootstrap machine", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			disk, err := client.PrepareRootDisk(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, disk)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared root disk %s for %s, %d GiB. VM launch and live qualification remain pending.\n", disk.ID, disk.MachineID, disk.CapacityBytes>>30)
			return err
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
func newRuntimeDisks(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "disks", Short: "Read retained image and root disk preparation records without waking VMs", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			inventory, err := client.DiskInventory(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, inventory)
			}
			writer := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(writer, "KIND\tID\tSTAGE\tCAPACITY BYTES\tGUID\tERROR")
			for _, template := range inventory.Templates {
				_, _ = fmt.Fprintf(writer, "image\t%s\t%s\t%d\t%s\t%s\n", template.ID, template.Stage, template.CapacityBytes, template.GUID, template.ErrorCode)
			}
			for _, root := range inventory.Roots {
				_, _ = fmt.Fprintf(writer, "root\t%s\t%s\t%d\t%s\t%s\n", root.ID, root.Stage, root.CapacityBytes, root.GUID, root.ErrorCode)
			}
			return writer.Flush()
		}}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
