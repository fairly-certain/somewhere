package runtimecli

import (
	"context"
	"fmt"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
	"github.com/spf13/cobra"
)

func newRuntimeCleanupListCommand[Item any](
	options *globalOptions,
	use, short string,
	fetch func(*machined.Client, context.Context) ([]Item, error),
	formatLine func(Item) string,
) *cobra.Command {
	var socket string
	command := &cobra.Command{
		Use:         use,
		Short:       short,
		Args:        cobra.NoArgs,
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, _ []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			items, err := fetch(client, cmd.Context())
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, items)
			}
			for _, item := range items {
				if _, err := fmt.Fprintln(cmd.OutOrStdout(), formatLine(item)); err != nil {
					return err
				}
			}
			return nil
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	return command
}

func newRuntimeCleanupStageCommand[Item any](
	options *globalOptions,
	use, short, requestFlagHelp string,
	hasForce bool,
	forceFlagHelp string,
	run func(*machined.Client, context.Context, string, string, bool) (Item, error),
	formatText func(Item) string,
) *cobra.Command {
	var socket, request string
	var force bool
	command := &cobra.Command{
		Use:         use,
		Short:       short,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{skipConfigAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			client := machined.NewClient(socket)
			defer client.Close()
			item, err := run(client, cmd.Context(), args[0], request, force)
			if err != nil {
				return err
			}
			if structured(options.format) {
				return output.Encode(cmd.OutOrStdout(), options.format, item)
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), formatText(item))
			return err
		},
	}
	command.Flags().StringVar(&socket, "socket", machined.DefaultSocket, "Local runtime administration socket")
	command.Flags().StringVar(&request, "request-id", "", requestFlagHelp)
	if hasForce {
		command.Flags().BoolVar(&force, "force", false, forceFlagHelp)
	}
	if err := command.MarkFlagRequired("request-id"); err != nil {
		panic(err)
	}
	return command
}

func newRuntimeAccountCleanups(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "account-cleanups", "Read account cleanup progress without changing machines",
		(*machined.Client).AccountCleanups,
		func(item machined.MachineAccountCleanup) string {
			return fmt.Sprintf("%s %s %s", item.ID, item.MachineID, item.Stage)
		})
}

func newRuntimeCleanupAccount(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "cleanup-machine-account STORAGE-CLEANUP-ID",
		"Remove only the reviewed inactive locked host account and empty group",
		"Stable 32-character hexadecimal ID for this account cleanup",
		false, "",
		func(c *machined.Client, ctx context.Context, id, request string, _ bool) (machined.MachineAccountCleanup, error) {
			return c.CleanupMachineAccount(ctx, id, request)
		},
		func(item machined.MachineAccountCleanup) string {
			return fmt.Sprintf("Account cleanup %s: %s. Numeric reservations and machine names remain held for final retirement.", item.ID, item.Stage)
		})
}

func newRuntimeFileCleanups(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "file-cleanups", "Read checked unit and jail cleanup progress without changing machines",
		(*machined.Client).FileCleanups,
		func(item machined.MachineFileCleanup) string {
			return fmt.Sprintf("%s %s %s checked generations %d", item.ID, item.MachineID, item.Stage, len(item.Completed))
		})
}

func newRuntimeCleanupFiles(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "cleanup-machine-files RETIREMENT-ID",
		"Remove reviewed inactive saved memory, units and jail files; retain diagnostics and other resources",
		"Stable 32-character hexadecimal ID for this file cleanup",
		false, "",
		func(c *machined.Client, ctx context.Context, id, request string, _ bool) (machined.MachineFileCleanup, error) {
			return c.CleanupMachineFiles(ctx, id, request)
		},
		func(item machined.MachineFileCleanup) string {
			return fmt.Sprintf("File cleanup %s: %s. Diagnostics, disks, accounts and network allocations remain retained.", item.ID, item.Stage)
		})
}

func newRuntimeNetworkCleanups(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "network-cleanups", "Read network cleanup progress without changing machines",
		(*machined.Client).NetworkCleanups,
		func(item machined.MachineNetworkCleanup) string {
			return fmt.Sprintf("%s %s %s", item.ID, item.MachineID, item.Stage)
		})
}

func newRuntimeCleanupNetwork(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "cleanup-machine-network FILE-CLEANUP-ID",
		"Remove retired TAP and policy, then release its address",
		"Stable 32-character hexadecimal ID for this network cleanup",
		false, "",
		func(c *machined.Client, ctx context.Context, id, request string, _ bool) (machined.MachineNetworkCleanup, error) {
			return c.CleanupMachineNetwork(ctx, id, request)
		},
		func(item machined.MachineNetworkCleanup) string {
			return fmt.Sprintf("Network cleanup %s: %s. Disks, accounts and machine names remain retained.", item.ID, item.Stage)
		})
}

func newRuntimeStorageCleanups(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "storage-cleanups", "Read storage cleanup progress without changing machines",
		(*machined.Client).StorageCleanups,
		func(item machined.MachineStorageCleanup) string {
			return fmt.Sprintf("%s %s %s", item.ID, item.MachineID, item.Stage)
		})
}

func newRuntimeCleanupStorage(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "cleanup-machine-storage NETWORK-CLEANUP-ID",
		"Remove only reviewed unreferenced machine volumes and checkpoints",
		"Stable 32-character hexadecimal ID for this storage cleanup",
		false, "",
		func(c *machined.Client, ctx context.Context, id, request string, _ bool) (machined.MachineStorageCleanup, error) {
			return c.CleanupMachineStorage(ctx, id, request)
		},
		func(item machined.MachineStorageCleanup) string {
			return fmt.Sprintf("Storage cleanup %s: %s. Accounts, machine names and recovery history remain retained.", item.ID, item.Stage)
		})
}

func newRuntimeProcessRetirements(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "process-retirements", "Read irreversible destruction process phases without changing machines",
		(*machined.Client).ProcessRetirements,
		func(item machined.MachineProcessRetirement) string {
			return fmt.Sprintf("%s %s %s checked generations %d", item.ID, item.MachineID, item.Stage, len(item.Proofs))
		})
}

func newRuntimeRetireProcesses(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "retire-machine-processes RESERVATION-ID",
		"Start irreversible destruction by stopping and checking owned VMM generations; retain all resources",
		"Stable 32-character hexadecimal ID for this irreversible process phase",
		true, "Stop only matched owned units when graceful guest shutdown is unavailable",
		(*machined.Client).RetireMachineProcesses,
		func(item machined.MachineProcessRetirement) string {
			return fmt.Sprintf("Process retirement %s: %s. Destruction exclusion is permanent; resources remain reserved.", item.ID, item.Stage)
		})
}

func newRuntimeMachineRetirements(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "machine-retirements", "Read terminal machine retirement history without changing resources",
		(*machined.Client).MachineRetirements,
		func(item machined.MachineRetirement) string {
			return fmt.Sprintf("%s %s %s retired", item.ID, item.Machine.ID, item.Machine.Spec.Name)
		})
}

func newRuntimeRetireMachine(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupStageCommand(options, "retire-machine ACCOUNT-CLEANUP-ID",
		"Commit checked terminal retirement and release the machine name and numeric reservations",
		"Stable 32-character hexadecimal ID for this terminal retirement",
		false, "",
		func(c *machined.Client, ctx context.Context, id, request string, _ bool) (machined.MachineRetirement, error) {
			return c.RetireMachine(ctx, id, request)
		},
		func(item machined.MachineRetirement) string {
			return fmt.Sprintf("Retired %s (%s). Active name and numeric reservations released; recovery history retained.", item.Machine.Spec.Name, item.Machine.ID)
		})
}

func newRuntimeMemoryCleanups(options *globalOptions) *cobra.Command {
	return newRuntimeCleanupListCommand(options, "memory-cleanups", "Read retained saved-memory cleanup progress without changing machines",
		(*machined.Client).MemoryCleanups,
		func(item machined.MachineMemoryCleanup) string {
			return fmt.Sprintf("%s %s %s", item.ID, item.MachineID, item.Stage)
		})
}
