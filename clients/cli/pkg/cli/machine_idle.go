package cli

import (
	"encoding/json"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

func newMachineWake(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var host, key string
	var noWait bool
	command := &cobra.Command{
		Use:     "wake <name>",
		Aliases: []string{"start"},
		Short:   "Start a sleeping machine through swd (alias: start)",
		Long: `Submits machine.start.v1 to swd for the machine the daemon's machines View names, with its
resource Generation as the precondition, prints the Operation at once and follows its journal until it settles.
Target accepts <name> (when unique) or <instance>/<name> (for example boat/my-vm).
-o jsonl prints the journal entries as they arrive and -o json the settled Operation.`,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			printed, err := runFleetAction(cmd, options, daemon, dashboard.ActionWake, args[0], host, key, noWait)
			if err != nil && !printed && encodedData(options.format) {
				_ = encodeOutput(cmd.OutOrStdout(), options.format, structuredError(err))
			}
			return err
		},
	}
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat it to retry without submitting twice (default: a fresh cli-<ULID>)")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the Intent")
	return command
}

func newMachineStop(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var host, key string
	var noWait bool
	command := &cobra.Command{
		Use:     "stop <name>",
		Aliases: []string{"sleep"},
		Short:   "Put a running machine to sleep through swd; its disk and work are kept (alias: sleep)",
		Long: `Submits machine.stop.v1 to swd for the machine the daemon's machines View names, with its
resource Generation as the precondition, prints the Operation at once and follows its journal until it settles.
Target accepts <name> (when unique) or <instance>/<name> (for example boat/my-vm).
-o jsonl prints the journal entries as they arrive and -o json the settled Operation.`,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			printed, err := runFleetAction(cmd, options, daemon, dashboard.ActionSleep, args[0], host, key, noWait)
			if err != nil && !printed && encodedData(options.format) {
				_ = encodeOutput(cmd.OutOrStdout(), options.format, structuredError(err))
			}
			return err
		},
	}
	command.Flags().StringVar(&host, "host", "", "Host the machine is on, as sw fleet names it, when its name is on more than one")
	command.Flags().StringVar(&key, "key", "", "Intent key; repeat it to retry without submitting twice (default: a fresh cli-<ULID>)")
	command.Flags().BoolVar(&noWait, "no-wait", false, "Return once the daemon accepts the Intent")
	return command
}

// newMachineResize changes an Apple machine's memory cap through swd, restarting it when
// it runs. SOMEWHERE_SERVICE_MEMORY inside a machine names this command.
func newMachineResize(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var memoryMiB int
	command := &cobra.Command{
		Use: "resize <name> --memory-mib <MiB>", Short: "Change an Apple machine's memory cap, restarting it if it is running", Args: cobra.ExactArgs(1),
		Long: `Stops a running Apple machine, sets its memory cap and starts it again; its systemd units
and enabled services come back with it. A stopped machine stays stopped. Workloads with background
workers and companion services typically need 8192 MiB; 4096 may not be enough.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			view, err := access.machines(cmd.Context())
			if err != nil {
				return err
			}
			row, err := view.resolve(args[0], "", localHostName(options.config))
			if err != nil {
				return err
			}
			key, err := newIntentKey()
			if err != nil {
				return err
			}
			op, _, authority, err := access.submitRoot(cmd.Context(), capability.MachineResizeV1, key, false, map[string]any{
				"machine":    row.Machine,
				"memory_mib": memoryMiB,
			})
			if err != nil {
				return refusedAt(err)
			}
			if !terminal(op.State) {
				op, err = followWithApproval(cmd.Context(), cmd, access.client, op.ID, authority, nil)
				if err != nil {
					return refusedAt(err)
				}
			}
			if op.State != contract.OperationStateSucceeded {
				return operationFailureError(op)
			}
			op, _, err = access.client.hydrateOutputPointer(cmd.Context(), op)
			if err != nil {
				return err
			}
			result := cliResizeResult{Machine: row.Fleet.Name, MemoryMiB: memoryMiB}
			if op.Result != nil {
				if raw, err := json.Marshal(*op.Result); err == nil {
					_ = json.Unmarshal(raw, &result)
				}
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, result)
			}
			restarted := ""
			if result.Restarted {
				restarted = " and restarted it"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "capped %s at %d MiB%s\n", result.Machine, result.MemoryMiB, restarted)
			return err
		},
	}
	command.Flags().IntVar(&memoryMiB, "memory-mib", 0, "New memory cap in MiB (512 to 1048576)")
	_ = command.MarkFlagRequired("memory-mib")
	return command
}
