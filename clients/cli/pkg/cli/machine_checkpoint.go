package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/spf13/cobra"
)

// checkpointFlags are what revert, fork and retire share: the Intent's key and whether to
// follow it.
type checkpointFlags struct {
	key    string
	noWait bool
}

func (f *checkpointFlags) bind(command *cobra.Command) {
	command.Flags().StringVar(&f.key, "key", "", "Intent key; repeat it to follow the Operation it names without submitting twice (default: a fresh cli-<ULID>)")
	command.Flags().BoolVar(&f.noWait, "no-wait", false, "Return once the daemon accepts the Intent")
}

func newMachineRevert(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var f checkpointFlags
	var checkpoint string
	var start bool
	var yes bool
	command := &cobra.Command{
		Use: "revert <machine>", Short: "Put a machine back to a sealed checkpoint in place", Args: cobra.ExactArgs(1),
		Long: `Submits machine.revert.v1 to swd and follows it. The daemon reads the checkpoint (the machine's last seal
unless --checkpoint names one), stops the machine, restores its disk from the capture in place, and starts it
again when it ran before or --start is given. The machine keeps its name. The capture is of the disk only, so a
database in it recovers as after a crash.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			targetDesc := "its last sealed checkpoint"
			if checkpoint != "" {
				targetDesc = "checkpoint " + checkpoint
			}
			cliName := "sw"
			if root := cmd.Root(); root != nil && strings.TrimSpace(root.Name()) != "" {
				cliName = root.Name()
			}
			prompt := fmt.Sprintf("Revert %s disk state in place to %s (changes since that checkpoint will be overwritten)?", args[0], targetDesc)
			hint := fmt.Sprintf("Re-run with `%s machine revert %s --yes` to skip interactive confirmation.", cliName, args[0])
			if err := confirmDestructiveAction(cmd, options.format, yes, prompt, hint); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			arguments := map[string]any{"machine": args[0]}
			if checkpoint != "" {
				arguments["checkpoint"] = checkpoint
			}
			if start {
				arguments["start"] = true
			}
			return runCheckpointIntent(cmd, options, daemon, capabilityRevert, "revert", f, arguments)
		},
	}
	command.Flags().StringVar(&checkpoint, "checkpoint", "", "The sealed machine.checkpoint.v1 Operation to revert to (default: the machine's last seal)")
	command.Flags().BoolVar(&start, "start", false, "Start the machine after the revert even if it was stopped")
	command.Flags().BoolVar(&yes, "yes", false, "Skip interactive confirmation before overwriting disk state")
	f.bind(command)
	return command
}

func newMachineFork(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var f checkpointFlags
	var checkpoint string
	var copies []string
	var keep bool
	command := &cobra.Command{
		Use: "fork <machine> --copy <name> [--copy <name>...]", Short: "Fork a stopped machine into copies with their own identity", Args: cobra.ExactArgs(1),
		Long: `Submits machine.fork.v1 to swd and follows it. The daemon checkpoints the stopped machine unless --checkpoint
names a seal, makes each copy from the capture, starts it, and gives it its own machine ID and SSH host keys. The
checkpoint the fork made is retired once every copy stands, unless --keep is given. A machine that hosts a managed
guest is refused until brokered access serves it.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(copies) == 0 {
				return clierror.New("SW_MACHINE_NAME_INVALID", "name at least one copy with --copy")
			}
			arguments := map[string]any{"machine": args[0], "copies": copies}
			if checkpoint != "" {
				arguments["checkpoint"] = checkpoint
			}
			if keep {
				arguments["keep"] = true
			}
			return runCheckpointIntent(cmd, options, daemon, capabilityFork, "fork", f, arguments)
		},
	}
	command.Flags().StringArrayVar(&copies, "copy", nil, "A copy's name; repeat for each copy")
	command.Flags().StringVar(&checkpoint, "checkpoint", "", "A sealed checkpoint of the machine to fork from (default: a new one)")
	command.Flags().BoolVar(&keep, "keep", false, "Keep the checkpoint the fork makes")
	f.bind(command)
	return command
}

func newMachineCheckpoint(options *globalOptions, daemon daemonPaths) *cobra.Command {
	command := &cobra.Command{Use: "checkpoint", Short: "Act on a machine's sealed checkpoints", Args: cobra.NoArgs}
	var createFlags checkpointFlags
	var createInstance string
	create := &cobra.Command{
		Use:     "create <machine>",
		Aliases: []string{"seal"},
		Short:   "Seal a checkpoint of a stopped machine through swd",
		Args:    cobra.ExactArgs(1),
		Long: `Submits machine.checkpoint.v1 to swd to capture a stopped machine's disk state
and seal the resulting checkpoint Operation in the journal. Prints the checkpoint Operation ID
that sw machine revert, sw machine fork, and sw machine checkpoint export accept.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			arguments := map[string]any{"machine": args[0]}
			if strings.TrimSpace(createInstance) != "" {
				arguments["instance"] = strings.TrimSpace(createInstance)
			}
			return runCheckpointCreate(cmd, options, daemon, createFlags, args[0], arguments)
		},
	}
	create.Flags().StringVar(&createInstance, "instance", "", "Provider instance that owns the machine (default: inferred from target)")
	createFlags.bind(create)
	command.AddCommand(create)

	var f checkpointFlags
	retire := &cobra.Command{
		Use: "retire <operation>", Short: "Retire a sealed checkpoint so nothing restores from it again", Args: cobra.ExactArgs(1),
		Long: `Submits machine.checkpoint.retire.v1 to swd and follows it. The daemon refuses it with SW_CHECKPOINT_PINNED,
and removes nothing, while the checkpoint is its machine's last seal or a revert, a fork or an export names it.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCheckpointIntent(cmd, options, daemon, capabilityRetire, "retire", f, map[string]any{"checkpoint": args[0]})
		},
	}
	f.bind(retire)
	command.AddCommand(retire)
	return command
}

func runCheckpointCreate(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, f checkpointFlags, fallbackMachine string, arguments map[string]any) error {
	key, explicit := f.key, f.key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return err
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	op, accepted, authority, err := access.submitRoot(cmd.Context(), capabilityCheckpoint, key, explicit, arguments)
	if err != nil {
		return refusedAt(err)
	}
	out := cmd.OutOrStdout()
	verb := "Accepted"
	if !accepted {
		verb = "Following"
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s %s: %s (key %s)\n", verb, op.ID, capabilityCheckpoint, key)
	if f.noWait {
		if structured(options.format) {
			return encodeOutput(out, options.format, op)
		}
		return nil
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_OPERATION_INTERACTION", capabilityCheckpoint+" asked for "+interaction.Purpose).
			WithOperation(op.ID)
	})
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	hydrated, machineRes, err := checkpointCreateResult(cmd.Context(), access.client, settled)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	capture := checkpointCapture(hydrated, machineRes)
	if structured(options.format) {
		payload := map[string]any{
			"checkpoint": settled.ID,
			"operation":  settled.ID,
			"machine":    machineRes,
		}
		if capture != "" {
			payload["capture"] = capture
		}
		if sealed, ok := hydrated["sealed"]; ok && sealed != nil {
			payload["sealed"] = sealed
		}
		return encodeOutput(out, options.format, payload)
	}
	return renderCheckpointCreateResult(out, fallbackMachine, settled.ID, capture, machineRes)
}

func checkpointCreateResult(ctx context.Context, client daemonClient, op contract.Operation) (map[string]any, map[string]any, error) {
	if op.State != contract.OperationStateSucceeded {
		_, err := checkpointResult(ctx, client, op, "machine")
		return nil, nil, err
	}
	op, err := client.hydrateOperation(ctx, op, "machine", "sealed")
	if err != nil {
		return nil, nil, err
	}
	var result map[string]any
	if op.Result != nil {
		result = *op.Result
	}
	machineRes, _ := result["machine"].(map[string]any)
	return result, machineRes, nil
}

func checkpointCapture(result, machineRes map[string]any) string {
	if c, ok := machineRes["capture"].(string); ok && strings.TrimSpace(c) != "" {
		return strings.TrimSpace(c)
	}
	if sealed, ok := result["sealed"].(map[string]any); ok {
		if c, ok := sealed["capture"].(string); ok && strings.TrimSpace(c) != "" {
			return strings.TrimSpace(c)
		}
	}
	return ""
}

func renderCheckpointCreateResult(out io.Writer, fallbackMachine, checkpointID, capture string, result map[string]any) error {
	machineName := fallbackMachine
	if m, ok := result["machine"].(string); ok && m != "" {
		machineName = m
	} else if m, ok := result["name"].(string); ok && m != "" {
		machineName = m
	}
	state := ""
	if s, ok := result["observed"].(string); ok && s != "" {
		state = s
	} else if s, ok := result["state"].(string); ok && s != "" {
		state = s
	}
	suffix := ""
	if checkpointID != "" {
		suffix = " (" + checkpointID + ")"
	}
	captureSuffix := ""
	if capture != "" {
		captureSuffix = " capture " + capture
	}
	var err error
	if state != "" {
		_, err = fmt.Fprintf(out, "checkpoint sealed for %s (%s)%s%s\n", machineName, state, suffix, captureSuffix)
	} else {
		_, err = fmt.Fprintf(out, "checkpoint sealed for %s%s%s\n", machineName, suffix, captureSuffix)
	}
	if err != nil {
		return err
	}
	if capture != "" {
		_, err = fmt.Fprintf(out, "Next: sw machine create <name> --from-snapshot %s\n", capture)
		return err
	}
	return nil
}

func runCheckpointIntent(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, capName, member string, f checkpointFlags, arguments map[string]any) error {
	return runFollowedIntent(cmd, options, daemon, capName, member, f, arguments, func(out io.Writer, result map[string]any) error {
		return renderCheckpointResult(out, member, result)
	})
}

func runFollowedIntent(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, capName, member string, f checkpointFlags, arguments map[string]any, render func(io.Writer, map[string]any) error) error {
	key, explicit := f.key, f.key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return err
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return err
	}
	op, accepted, authority, err := access.submitRoot(cmd.Context(), capName, key, explicit, arguments)
	if err != nil {
		return refusedAt(err)
	}
	out := cmd.OutOrStdout()
	verb := "Accepted"
	if !accepted {
		verb = "Following"
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s %s: %s (key %s)\n", verb, op.ID, capName, key)
	if f.noWait {
		if structured(options.format) {
			return encodeOutput(out, options.format, op)
		}
		return nil
	}
	settled, err := followWrite(cmd, access, op, authority, func(interaction *contract.Interaction) (map[string]any, error) {
		return nil, clierror.New("SW_OPERATION_INTERACTION", capName+" asked for "+interaction.Purpose).
			WithOperation(op.ID)
	})
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	result, err := checkpointResult(cmd.Context(), access.client, settled, member)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if structured(options.format) {
		return encodeOutput(out, options.format, result)
	}
	return render(out, result)
}

func checkpointResult(ctx context.Context, client daemonClient, op contract.Operation, member string) (map[string]any, error) {
	if op.State != contract.OperationStateSucceeded {
		op, _, _ = client.hydrateOutputPointer(ctx, op)
		var result map[string]any
		if op.Result != nil {
			result = *op.Result
		}
		data, err := json.Marshal(result["error"])
		var detail contract.ErrorDetail
		if err == nil && json.Unmarshal(data, &detail) == nil && detail.Message != "" {
			return nil, (&daemonRefusal{operation: op.ID, detail: detail}).asCLIError()
		}
		return nil, clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	op, err := client.hydrateOperation(ctx, op, member)
	if err != nil {
		return nil, err
	}
	var result map[string]any
	if op.Result != nil {
		result = *op.Result
	}
	found, _ := result[member].(map[string]any)
	return found, nil
}

func renderCheckpointResult(out io.Writer, member string, result map[string]any) error {
	text := func(name string) string { return fmt.Sprint(result[name]) }
	var lines []string
	switch member {
	case "revert":
		lines = append(lines, fmt.Sprintf("%s is back at checkpoint %s (capture %s); started: %s", text("machine"), text("checkpoint"), text("capture"), text("started")))
	case "fork":
		lines = append(lines, fmt.Sprintf("%s forked from checkpoint %s (capture %s); checkpoint kept: %s", text("machine"), text("checkpoint"), text("capture"), text("kept")))
		copies, _ := result["copies"].([]any)
		for _, c := range copies {
			made, _ := c.(map[string]any)
			identity, _ := made["identity"].(map[string]any)
			lines = append(lines, fmt.Sprintf("  %v: %v, machine ID %v", made["machine"], made["state"], identity["machine_id"]))
		}
	case "retire":
		lines = append(lines, fmt.Sprintf("checkpoint %s retired (capture %s)", text("checkpoint"), text("capture")))
	}
	if member != "retire" {
		lines = append(lines, "The capture is of the disk only: a database in it recovers as after a crash.")
	}
	_, err := fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}
