package runtimecli

import (
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeStorage(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{Use: "storage", Short: "Inspect or prepare Forge-owned Linux storage", Args: cobra.NoArgs}
	command.PersistentFlags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	status := &cobra.Command{Use: "status", Short: "Observe storage without importing pools or waking machines", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			result, err := client.StorageStatus(cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, result)
			}
			if result.Store == nil {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "Forge storage is not configured.")
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Forge storage %s: setup stage %s, pool GUID %s, observation %s\n", result.Store.ID, result.Store.Stage, result.Store.GUID, result.ErrorCode)
			return err
		}}
	var apply bool
	var request machined.StorageRequest
	initialise := &cobra.Command{Use: "init", Short: "Review or initialise a separate Forge ZFS pool", Args: cobra.NoArgs, Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if request.StateQuotaGiB == 0 {
				request.StateQuotaGiB = request.CapacityGiB / 2
			}
			client := machined.NewClient(socket)
			defer client.Close()
			if apply {
				result, err := client.InitialiseStorage(cmd.Context(), request)
				if err != nil {
					return err
				}
				if structured(options.format) {
					return output.Encode(cmd.OutOrStdout(), options.format, result)
				}
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "Prepared Forge storage %s, pool GUID %s. VM volumes and live qualification remain pending.\n", result.ID, result.GUID)
				return err
			}
			plan, err := client.StoragePlan(cmd.Context(), request)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, plan)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Pool: %s\nPrivate backing directory: %s\nCapacity: %d GiB\nSaved-state quota: %d GiB\nHost reserve: %d GiB\nDry run complete. Add --apply to prepare owned storage.\n", plan.Pool, plan.Directory, plan.Request.CapacityGiB, plan.Request.StateQuotaGiB, plan.HostReserveBytes>>30)
			return err
		}}
	initialise.Flags().Uint32Var(&request.CapacityGiB, "capacity-gib", 512, "Sparse backing-file capacity in GiB")
	initialise.Flags().Uint32Var(&request.StateQuotaGiB, "state-quota-gib", 0, "Saved-state quota in GiB (default: half the pool capacity)")
	initialise.Flags().BoolVar(&apply, "apply", false, "Prepare the reviewed private ZFS pool through the host service")
	command.AddCommand(status, initialise)
	return command
}

func newRuntimePersistentStorage(options *globalOptions) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:         "persistent-storage MACHINE",
		Short:       "Account for the machine's runtime-managed persistent block devices",
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			value, err := client.PersistentStorage(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, value)
			}
			if options.format == output.Quiet {
				return nil
			}
			return output.Encode(cmd.OutOrStdout(), output.JSON, value)
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime Unix socket")
	return command
}
