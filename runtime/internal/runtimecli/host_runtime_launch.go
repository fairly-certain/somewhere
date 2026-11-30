package runtimecli

import (
	"encoding/json"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeLaunchReview(options *globalOptions) *cobra.Command {
	var socket string
	var network bool
	command := &cobra.Command{Use: "launch-plan ID", Short: "Check pinned launch inputs and review the jail and unit without starting a VM", Args: cobra.ExactArgs(1), Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			review, err := client.ReviewLaunch(cmd.Context(), args[0], network)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, review)
			}
			boot, err := json.MarshalIndent(review.BootConfig, "", "  ")
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Launch review %s for %s\nChecked VMM %s and kernel %s. Root disk GUID %s.\nHost account %s, UID %d, GID %d.\n\nProposed %s:\n%s\nProposed jailed boot.json:\n%s\n\nOutstanding checks: %v\nThis review creates no jail, device or unit, and starts no VM.\n", review.ReviewID, review.MachineID, review.VMM.ManifestSHA256, review.Kernel.ManifestSHA256, review.Root.GUID, review.Identity.Name, review.Identity.UID, review.Identity.GID, review.UnitName, review.Unit, boot, review.Outstanding)
			return err
		}}
	command.Flags().BoolVar(&network, "network", false, "Check and review the reserved NIC and current network policy")
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
