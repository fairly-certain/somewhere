package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

const (
	maxCreateCount = 100
	// createsInFlight leaves room in swd's queue for each provider, which takes 64 effects
	// at once and also serves everyone else's commands.
	createsInFlight = 16
)

// createdMachine is one machine of a create --count: one line, or one JSON row.
type createdMachine struct {
	Machine   string                   `json:"machine" yaml:"machine"`
	Status    string                   `json:"status" yaml:"status"`
	Operation string                   `json:"operation,omitempty" yaml:"operation,omitempty"`
	Tries     int                      `json:"tries,omitempty" yaml:"tries,omitempty"`
	Result    *cliLifecycleResult      `json:"result,omitempty" yaml:"result,omitempty"`
	Error     *structuredErrorResponse `json:"error,omitempty" yaml:"error,omitempty"`

	index int
	err   error
}

type createManyResult struct {
	Requested int              `json:"requested" yaml:"requested"`
	Created   int              `json:"created" yaml:"created"`
	Failed    []string         `json:"failed" yaml:"failed"`
	Machines  []createdMachine `json:"machines" yaml:"machines"`
}

type createManyErrorResponse struct {
	ContractVersion contract.ContractVersion `json:"contract_version" yaml:"contract_version"`
	Operation       string                   `json:"operation,omitempty" yaml:"operation,omitempty"`
	Retryable       bool                     `json:"retryable" yaml:"retryable"`
	NextCommand     string                   `json:"next_command,omitempty" yaml:"next_command,omitempty"`
	Error           contract.ErrorDetail     `json:"error" yaml:"error"`
	Requested       int                      `json:"requested" yaml:"requested"`
	Created         int                      `json:"created" yaml:"created"`
	Failed          []string                 `json:"failed" yaml:"failed"`
	Machines        []createdMachine         `json:"machines" yaml:"machines"`
}

func runMachineCreateMany(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, f lifecycleFlags, name string, count int) error {
	if count < 1 || count > maxCreateCount {
		return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_COUNT_INVALID", fmt.Sprintf("--count %d must be between 1 and %d", count, maxCreateCount)))
	}
	if f.plan || f.applyPlan != "" {
		return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_COUNT_INVALID", "--count cannot be combined with --plan or --apply-plan, which describe one machine"))
	}
	if f.metadata == nil && len(f.metadataRaw) > 0 {
		metadata, err := parseMetadataFlags(f.metadataRaw)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		f.metadata = metadata
	}
	explicit := f.key != ""
	if explicit && !intentKeyPattern.MatchString(f.key) {
		return printRefusal(cmd, options.format, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit"))
	}
	if !explicit {
		var err error
		if f.key, err = newIntentKey(); err != nil {
			return printRefusal(cmd, options.format, err)
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}

	creator := &machineCreator{cmd: cmd, access: access.withWriteIntent(), flags: f, explicit: explicit, pacer: newStartPacer(f.startWait, cmd.ErrOrStderr())}
	settled := make(chan createdMachine, count)
	slots := make(chan struct{}, createsInFlight)
	var running sync.WaitGroup
	for index := 1; index <= count; index++ {
		running.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			machine := creator.create(cmd.Context(), fmt.Sprintf("%s-%d", name, index), fmt.Sprintf("%s-%d", f.key, index))
			machine.index = index
			settled <- machine
		})
	}
	go func() {
		running.Wait()
		close(settled)
	}()

	result := createManyResult{Requested: count, Failed: []string{}}
	for machine := range settled {
		result.Machines = append(result.Machines, machine)
		if err := printCreatedMachine(cmd.OutOrStdout(), options.format, machine); err != nil {
			return err
		}
	}
	slices.SortFunc(result.Machines, func(a, b createdMachine) int { return cmp.Compare(a.index, b.index) })
	for _, machine := range result.Machines {
		if machine.err != nil {
			result.Failed = append(result.Failed, machine.Machine)
		} else if machine.Status == "created" {
			result.Created++
		}
	}
	if len(result.Failed) == 0 {
		if structured(options.format) {
			if err := encodeOutput(cmd.OutOrStdout(), options.format, result); err != nil {
				return err
			}
		}
		return nil
	}
	ctxFlag := ""
	if ctxName := hintContextFor(cmd, access.client); ctxName != "" {
		ctxFlag = " --context " + shellQuoteArg(ctxName)
	}
	listCmd := fmt.Sprintf("%s%s machine list", cliBinaryName(cmd), ctxFlag)
	failure := clierror.New("SW_MACHINE_CREATE_INCOMPLETE", fmt.Sprintf("%d of %d machines were not created: %s", len(result.Failed), count, strings.Join(result.Failed, ", "))).
		WithHint(fmt.Sprintf("Inspect per-machine errors in `machines` and check existing resources with `%s`.", listCmd)).
		WithNextCommand(listCmd)
	if cmd.Context().Err() != nil {
		failure = failure.WithHint(fmt.Sprintf("The daemon carries on with the ones already sent. Check them with `%s`.", listCmd)).WithExitCode(exitOperationCancelled)
	}
	if structured(options.format) {
		errResp := structuredErrorWithFallback(cmd, failure)
		combined := createManyErrorResponse{
			ContractVersion: errResp.ContractVersion,
			Operation:       errResp.Operation,
			Retryable:       errResp.Retryable,
			NextCommand:     errResp.NextCommand,
			Error:           errResp.Error,
			Requested:       result.Requested,
			Created:         result.Created,
			Failed:          result.Failed,
			Machines:        result.Machines,
		}
		if err := encodeOutput(cmd.OutOrStdout(), options.format, combined); err != nil {
			return err
		}
	}
	return failure
}

// printCreatedMachine prints a settled machine's line, or its JSON row under -o jsonl.
func printCreatedMachine(out io.Writer, format output.Format, machine createdMachine) error {
	switch format {
	case output.JSONL:
		return encodeOutput(out, jsonForStream(format), machine)
	case output.Table:
		line := machine.Status + " " + machine.Machine
		if machine.err != nil {
			line += ": " + oneLineError(machine.err)
		}
		_, err := fmt.Fprintln(out, line)
		return err
	default:
		return nil
	}
}

// oneLineError is an error's code and the first paragraph of its message on one line.
func oneLineError(err error) string {
	message := err.Error()
	var typed *clierror.Error
	if errors.As(err, &typed) {
		message = typed.Code + ": " + typed.Message
	}
	first, _, _ := strings.Cut(message, "\n\n")
	return strings.Join(strings.Fields(first), " ")
}

type machineCreator struct {
	cmd      *cobra.Command
	access   daemonAccess
	flags    lifecycleFlags
	explicit bool
	pacer    *startPacer
	// asking lets one approval prompt use the terminal at a time.
	asking sync.Mutex
}

func (c *machineCreator) create(ctx context.Context, target, key string) createdMachine {
	machine := createdMachine{Machine: target, Status: "created"}
	fail := func(err error) createdMachine {
		detail := structuredErrorWithFallback(c.cmd, err)
		if detail.Error.Hint == nil || strings.TrimSpace(*detail.Error.Hint) == "" {
			hint := "Inspect the daemon and machine state before retrying."
			if detail.NextCommand != "" {
				hint = fmt.Sprintf("Run `%s` for command options or inspect the daemon/machine state before retrying.", detail.NextCommand)
			}
			detail.Error.Hint = &hint
		}
		machine.Status, machine.Error, machine.err = "failed", &detail, err
		return machine
	}
	for attempt := 1; ; attempt++ {
		if err := c.pacer.ready(ctx); err != nil {
			return fail(err)
		}
		machine.Tries = attempt
		tryKey := startAttemptKey(key, attempt)
		if !intentKeyPattern.MatchString(tryKey) {
			return fail(clierror.New("SW_INTENT_KEY", fmt.Sprintf("the key %q is over 128 characters; use a shorter --key", tryKey)).
				WithHint("Pass a shorter --key (1 to 128 letters, digits, dots, dashes, and underscores, starting with a letter or digit)."))
		}
		capability := lifecycleCapabilities[machineOpCreate]
		op, fresh, authority, err := c.access.submitRoot(ctx, capability, tryKey, c.explicit, c.flags.arguments(target))
		if err != nil {
			return fail(refusedAt(err))
		}
		machine.Operation = op.ID
		if c.flags.noWait {
			machine.Status = "accepted"
			return machine
		}
		result, err := c.awaitCreate(ctx, op.ID, authority)
		if err == nil {
			c.pacer.succeeded()
			machine.Result = &result
			if c.flags.dryRun {
				machine.Status = "checked" // A dry run makes no machine.
			}
			return machine
		}
		if limit, limited := readStartLimit(err, startLimitTime.now()); limited && !limit.long && !fresh {
			// An earlier run of this command already made this try.
			continue
		}
		if err = c.pacer.limited(err); err != nil {
			return fail(err)
		}
	}
}

func (c *machineCreator) awaitCreate(ctx context.Context, opID, authority string) (cliLifecycleResult, error) {
	ask := askLifecycle(c.cmd, c.access.client)
	settled, err := c.access.client.followAnsweringPlan(ctx, opID, authority, nil, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		c.asking.Lock()
		defer c.asking.Unlock()
		return ask(waiting, attempt, interaction)
	})
	if err != nil {
		if ctx.Err() != nil {
			return cliLifecycleResult{}, clierror.New("SW_OPERATION_DETACHED", "stopped waiting for "+opID+"; it still runs in the background").WithOperation(opID)
		}
		return cliLifecycleResult{}, refusedAt(err)
	}
	return lifecycleResult(ctx, c.access.client, settled)
}
