package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// The capabilities forge machine create, provision and refresh submit.
var lifecycleCapabilities = map[string]string{
	machineOpCreate: capability.MachineCreateV1, machineOpProvision: capability.MachineProvisionV1, machineOpRefresh: capability.MachineRefreshV1,
}

// machineCreateNow returns the current time for --ttl lease computation. It is a var so tests
// can freeze the clock deterministically.
var machineCreateNow = time.Now

const maxMachineTTL = 30 * 24 * time.Hour

// lifecycleFlags are the flags the three lifecycle commands share, and the Intent's
// arguments they set: only the ones given, so the same command gives the same payload.
type lifecycleFlags struct {
	key, instance, branch, from, fromSnapshot, seed, resourceProfile string
	memoryMiB                                                        int
	metadataRaw                                                      []string
	metadata                                                         map[string]any
	ttl                                                              time.Duration
	ttlSet                                                           bool
	ttlFixed                                                         bool
	noWait, dryRun, offline, resume, refreshDB                       bool
	noCredentials, noAgentCredentials, repair                        bool
	plan                                                             bool
	applyPlan                                                        string
	// startWait is how long a create keeps trying while the provider's start limit refuses it.
	startWait time.Duration
}

func (f lifecycleFlags) arguments(target string) map[string]any {
	machineArg := target
	if f.instance != "" && !strings.Contains(machineArg, "/") {
		machineArg = f.instance + "/" + machineArg
	}
	arguments := map[string]any{"machine": machineArg}
	from := strings.TrimSpace(f.from)
	if from == "" {
		from = strings.TrimSpace(f.fromSnapshot)
	}
	for name, value := range map[string]string{"instance": f.instance, "branch": f.branch, "from": from, "seed": f.seed, "resource_profile": f.resourceProfile} {
		if value != "" {
			arguments[name] = value
		}
	}
	if f.ttlSet && f.ttl > 0 {
		arguments["ttl_seconds"] = int64(f.ttl / time.Second)
		mode := "sliding"
		if f.ttlFixed {
			mode = "fixed"
		}
		arguments["ttl_mode"] = mode
		arguments["reap_action"] = "delete"
	}
	if f.memoryMiB != 0 {
		arguments["memory_mib"] = f.memoryMiB
	}
	if len(f.metadata) > 0 {
		meta := make(map[string]any, len(f.metadata))
		for k, v := range f.metadata {
			meta[k] = v
		}
		arguments["metadata"] = meta
	}
	for name, on := range map[string]bool{
		"dry_run": f.dryRun, "offline": f.offline, "resume": f.resume, "refresh_db": f.refreshDB,
		"no_credentials": f.noCredentials, "no_agent_credentials": f.noAgentCredentials, "repair": f.repair,
	} {
		if on {
			arguments[name] = true
		}
	}
	return arguments
}

func prepareMachineCreateFlags(cmd *cobra.Command, f *lifecycleFlags) error {
	fromChanged := cmd != nil && cmd.Flags().Changed("from")
	fromSnapshotChanged := cmd != nil && cmd.Flags().Changed("from-snapshot")
	if (fromChanged && fromSnapshotChanged) || (strings.TrimSpace(f.from) != "" && strings.TrimSpace(f.fromSnapshot) != "") {
		return clierror.New("SW_USAGE", "specify either --from or --from-snapshot, not both").
			WithNextCommand("sw machine create --help")
	}
	if fromSnapshotChanged && strings.TrimSpace(f.fromSnapshot) == "" {
		return clierror.New("SW_USAGE", "--from-snapshot must not be empty").
			WithNextCommand("sw machine create --help")
	}
	if fromChanged && strings.TrimSpace(f.from) == "" {
		return clierror.New("SW_USAGE", "--from must not be empty").
			WithNextCommand("sw machine create --help")
	}
	metadata, err := parseMetadataFlags(f.metadataRaw)
	if err != nil {
		return err
	}
	ttlChanged := cmd != nil && cmd.Flags().Changed("ttl")
	if f.ttlFixed && !ttlChanged && f.ttl == 0 {
		return clierror.New("SW_MACHINE_TTL_INVALID", "--ttl-fixed requires --ttl").
			WithHint("Re-run with a duration such as --ttl 2h --ttl-fixed.").
			WithNextCommand("sw machine create --help")
	}
	if ttlChanged || f.ttl != 0 {
		f.ttlSet = true
		if f.ttl < time.Minute {
			return clierror.New("SW_MACHINE_TTL_INVALID", fmt.Sprintf("--ttl %s must be at least 1m", f.ttl)).
				WithHint("Use a duration such as --ttl 30m or --ttl 2h.").
				WithNextCommand("sw machine create --help")
		}
		if f.ttl > maxMachineTTL {
			return clierror.New("SW_MACHINE_TTL_INVALID", fmt.Sprintf("--ttl %s exceeds the 720h (30 day) maximum", f.ttl)).
				WithHint("Use a duration of at most 720h (2592000s).").
				WithNextCommand("sw machine create --help")
		}
		for _, reserved := range []string{"sw.managed", "sw.lease_until", "sw.reap_action", "sw.ttl_seconds", "sw.ttl_mode"} {
			if _, exists := metadata[reserved]; exists {
				return clierror.New("SW_MACHINE_TTL_INVALID", fmt.Sprintf("--metadata %s conflicts with --ttl", reserved)).
					WithHint("Remove the conflicting --metadata entry and let --ttl set it.").
					WithNextCommand("sw machine create --help")
			}
		}
	}
	f.metadata = metadata
	return nil
}

func parseMetadataFlags(entries []string) (map[string]any, error) {
	if len(entries) == 0 {
		return nil, nil
	}
	out := make(map[string]any, len(entries))
	for _, entry := range entries {
		k, v, ok := strings.Cut(entry, "=")
		key := strings.TrimSpace(k)
		if !ok || key == "" {
			return nil, clierror.New(
				"SW_MACHINE_METADATA_INVALID",
				fmt.Sprintf("invalid --metadata %q: expected key=value with a non-empty key", entry),
			)
		}
		out[key] = v
	}
	return out, nil
}

// waitFlags adds --key and --no-wait, as forge fleet wake has them.
func (f *lifecycleFlags) waitFlags(command *cobra.Command) {
	command.Flags().StringVar(&f.key, "key", "", "Intent key; repeat it to follow the Operation it names without submitting twice (default: a fresh cli-<ULID>)")
	command.Flags().BoolVar(&f.noWait, "no-wait", false, "Return once the daemon accepts the Intent")
}

// lifecycleLong is the commands' shared help on how they run.
const lifecycleLong = `Submits %s to swd, prints the Operation at once and follows its journal until it settles. The daemon
runs one child Operation per stage, so a killed daemon resumes the stage it was in without repeating the ones
before it. Human output shows each stage as it begins and then the result; -o jsonl prints the journal entries
as they arrive; -o json prints the composed result. --key names the Intent: the same command run again with the
same key follows the Operation that key already names and never submits twice.`

func newMachineCreate(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var f lifecycleFlags
	var count int
	command := &cobra.Command{
		Use: "create <name>", Annotations: map[string]string{streamsAnnotation: "true"}, Short: "Create or clone and provision a development machine", Args: cobra.ExactArgs(1),
		Long: fmt.Sprintf(lifecycleLong, lifecycleCapabilities[machineOpCreate]) + `

--count N makes <name>-1 to <name>-N at once, prints one line per machine as it settles, and exits non-zero
naming the ones that failed. When the provider says its limit on machine starts is reached, create says so in one
line, waits and tries again for up to --start-wait (default 5m; 0 fails at once). It never pays for extra starts.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if f.startWait < 0 {
				return printRefusal(cmd, options.format, clierror.New("SW_MACHINE_START_WAIT_INVALID", fmt.Sprintf("--start-wait %s must not be negative", f.startWait)))
			}
			if err := prepareMachineCreateFlags(cmd, &f); err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if cmd.Flags().Changed("count") {
				return runMachineCreateMany(cmd, options, daemon, f, args[0], count)
			}
			return runLifecycle(cmd, options, daemon, machineOpCreate, f, args[0])
		},
	}
	command.Flags().StringVar(&f.instance, "instance", "", "Provider instance to create the machine on, as listed by sw provider list")
	command.Flags().StringVar(&f.branch, "branch", "", "Branch to provision (required for local ticket provisioning; optional for pre-baked remote snapshots)")
	command.Flags().BoolVar(&f.resume, "resume", false, "Skip the Apple provisioning steps a previous run of the same branch completed (credentials and repository branches); database checks, builds and units always run")
	command.Flags().IntVar(&f.memoryMiB, "memory-mib", 0, "Memory limit for a new machine in MiB, overriding its provider default; existing machines retain their limits")
	command.Flags().StringArrayVar(&f.metadataRaw, "metadata", nil, "Key-value metadata tag in key=value form attached to the created machine (repeatable)")
	command.Flags().StringVar(&f.from, "from", "", "Existing machine, snapshot, or capture ID to clone")
	command.Flags().StringVar(&f.fromSnapshot, "from-snapshot", "", "Saved snapshot or capture ID to boot the new machine from (cannot be combined with --from)")
	command.Flags().DurationVar(&f.ttl, "ttl", 0, "Auto-delete lease duration (e.g. 30m, 2h; 1m..=720h), sliding on activity unless --ttl-fixed is set")
	command.Flags().BoolVar(&f.ttlFixed, "ttl-fixed", false, "Expire --ttl at a fixed wall-clock time instead of extending on activity")
	command.Flags().StringVar(&f.resourceProfile, "resource-profile", "", "Machine sizing preset: standard (8 CPU/12 GiB) or solver (16 CPU/24 GiB)")
	command.Flags().StringVar(&f.seed, "seed", "", "Stored Apple base disk to copy (default: base)")
	command.Flags().BoolVar(&f.offline, "offline", false, "Use the Apple seed's cached Git refs; never claim they are fresh remote refs")
	command.Flags().BoolVar(&f.dryRun, "dry-run", false, "Resolve and validate the lifecycle plan without mutation")
	command.Flags().BoolVar(&f.plan, "plan", false, "Compute and print the canonical creation plan and plan hash without creating any machine")
	command.Flags().StringVar(&f.applyPlan, "apply-plan", "", "Apply only if the current canonical plan hash matches this value (fails with SW_PLAN_DRIFT otherwise)")
	command.Flags().BoolVar(&f.noCredentials, "no-credentials", false, "Push no credential copies into a mount-less guest")
	command.Flags().BoolVar(&f.noAgentCredentials, "no-agent-credentials", false, "Push Git and Jenkins credentials but no coding-agent logins")
	command.Flags().BoolVar(&f.refreshDB, "refresh-db", false, "Contact QA and replace the cloned local database contents")
	command.Flags().IntVar(&count, "count", 0, "Create this many machines at once, named <name>-1 to <name>-N (1..100)")
	command.Flags().DurationVar(&f.startWait, "start-wait", defaultStartWait, "How long to keep trying while the provider's start limit is reached (such as 90s or 10m; 0 fails at once)")
	f.waitFlags(command)
	installMachineCreateGroupedUsage(command)
	return command
}

func installMachineCreateGroupedUsage(command *cobra.Command) {
	coreFlagNames := map[string]bool{
		"instance":         true,
		"count":            true,
		"start-wait":       true,
		"branch":           true,
		"from":             true,
		"from-snapshot":    true,
		"ttl":              true,
		"resource-profile": true,
		"memory-mib":       true,
		"dry-run":          true,
		"plan":             true,
		"apply-plan":       true,
	}
	command.SetUsageFunc(func(c *cobra.Command) error {
		out := c.OutOrStderr()
		_, _ = fmt.Fprintf(out, "Usage:\n  %s\n", c.UseLine())
		if len(c.Aliases) > 0 {
			_, _ = fmt.Fprintf(out, "\nAliases:\n  %s\n", c.NameAndAliases())
		}
		if c.HasExample() {
			_, _ = fmt.Fprintf(out, "\nExamples:\n%s\n", c.Example)
		}
		coreSet := pflag.NewFlagSet("core", pflag.ContinueOnError)
		advSet := pflag.NewFlagSet("advanced", pflag.ContinueOnError)
		c.LocalFlags().VisitAll(func(fl *pflag.Flag) {
			if fl.Hidden {
				return
			}
			if coreFlagNames[fl.Name] {
				coreSet.AddFlag(fl)
			} else {
				advSet.AddFlag(fl)
			}
		})
		if usages := coreSet.FlagUsages(); usages != "" {
			_, _ = fmt.Fprintf(out, "\nCore Flags:\n%s", usages)
		}
		if usages := advSet.FlagUsages(); usages != "" {
			_, _ = fmt.Fprintf(out, "\nProvider & Advanced Flags:\n%s", usages)
		}
		if c.HasAvailableInheritedFlags() {
			_, _ = fmt.Fprintf(out, "\nGlobal Flags:\n%s", c.InheritedFlags().FlagUsages())
		}
		return nil
	})
}

func newMachineProvision(options *globalOptions, daemon daemonPaths) *cobra.Command {
	f := lifecycleFlags{branch: "master"}
	command := &cobra.Command{
		Use: "provision <name>", Annotations: map[string]string{streamsAnnotation: "true"}, Short: "Provision an existing development machine", Args: cobra.ExactArgs(1),
		Long: fmt.Sprintf(lifecycleLong, lifecycleCapabilities[machineOpProvision]),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLifecycle(cmd, options, daemon, machineOpProvision, f, args[0])
		},
	}
	command.Flags().StringVar(&f.branch, "branch", "master", "Branch to provision")
	command.Flags().BoolVar(&f.resume, "resume", false, "Skip the Apple provisioning steps a previous run of the same branch completed; builds and units always run")
	command.Flags().StringVar(&f.seed, "seed", "", "Stored Apple base disk to copy (default: base)")
	command.Flags().BoolVar(&f.offline, "offline", false, "Use cached Git refs from the Apple seed instead of GitLab")
	command.Flags().BoolVar(&f.dryRun, "dry-run", false, "Validate the exact machine and branch without installing or provisioning")
	command.Flags().BoolVar(&f.noCredentials, "no-credentials", false, "Push no credential copies into a mount-less guest")
	command.Flags().BoolVar(&f.noAgentCredentials, "no-agent-credentials", false, "Push Git and Jenkins credentials but no coding-agent logins")
	command.Flags().BoolVar(&f.refreshDB, "refresh-db", false, "Contact QA and destroy and replace local database contents")
	command.Flags().BoolVar(&f.repair, "repair", false, "Firecracker: reinstall what the machine's base lacks (provision.sh repair) before the ticket phase")
	f.waitFlags(command)
	return command
}

func newMachineRefresh(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var f lifecycleFlags
	command := &cobra.Command{
		Use: "refresh <name>", Annotations: map[string]string{streamsAnnotation: "true"}, Short: "Refresh code; prepare a replacement base for future ticket machines", Args: cobra.ExactArgs(1),
		Long: fmt.Sprintf(lifecycleLong, lifecycleCapabilities[machineOpRefresh]),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLifecycle(cmd, options, daemon, machineOpRefresh, f, args[0])
		},
	}
	command.Flags().BoolVar(&f.resume, "resume", false, "Resume the original Firecracker base operation with its frozen code and data policy")
	command.Flags().BoolVar(&f.offline, "offline", false, "Refresh the Apple base from cached default-branch refs without contacting GitLab")
	command.Flags().BoolVar(&f.dryRun, "dry-run", false, "Validate the exact machine without changing repositories")
	command.Flags().BoolVar(&f.refreshDB, "refresh-db", false, "For base only: contact QA and replace the shared local database slice")
	f.waitFlags(command)
	return command
}

// lifecycleEntry is what the human output reads from a journal entry: a progress entry's
// stage and counts.
type lifecycleEntry struct {
	Intent    string `json:"intent"`
	Stage     string `json:"stage"`
	Completed int    `json:"completed"`
	Total     int    `json:"total"`
}

// runLifecycle submits the lifecycle Intent for target and follows its journal.
func runLifecycle(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, operation string, f lifecycleFlags, target string) error {
	expectedPlanHash, err := validatePlanFlags(cmd, f.plan, f.applyPlan)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	key, explicit := f.key, f.key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return printRefusal(cmd, options.format, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit"))
	}
	if f.metadata == nil && len(f.metadataRaw) > 0 {
		metadata, err := parseMetadataFlags(f.metadataRaw)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		f.metadata = metadata
	}
	if f.plan || expectedPlanHash != "" {
		plan, replanCmd, planErr := buildMachineCreatePlan(cmd, operation, f, target)
		if planErr != nil {
			return printRefusal(cmd, options.format, planErr)
		}
		if f.plan {
			return renderMutationPlan(cmd, options.format, plan)
		}
		if err := verifyPlanHash(plan, expectedPlanHash, replanCmd); err != nil {
			return printRefusal(cmd, options.format, err)
		}
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return printRefusal(cmd, options.format, err)
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	access = access.withWriteIntent()
	pacer := newStartPacer(f.startWait, cmd.ErrOrStderr())
	var result cliLifecycleResult
	for attempt := 1; ; attempt++ {
		if err := pacer.ready(cmd.Context()); err != nil {
			return printRefusal(cmd, options.format, err)
		}
		op, fresh, authority, err := submitLifecycle(cmd, access, operation, f, target, startAttemptKey(key, attempt), explicit)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if f.noWait {
			if structured(options.format) || options.format == output.JSONL {
				return encodeOutput(cmd.OutOrStdout(), jsonForStream(options.format), op)
			}
			return nil
		}
		result, err = followLifecycle(cmd, options, access.client, op.ID, authority, target)
		if err == nil {
			break
		}
		if operation == machineOpCreate {
			if limit, limited := readStartLimit(err, startLimitTime.now()); limited && !limit.long && !fresh {
				// An earlier run of this command already made this try.
				continue
			}
			if err = pacer.limited(err); err == nil {
				continue
			}
		}
		if options.format != output.JSONL {
			return printRefusal(cmd, options.format, err)
		}
		return err
	}
	if options.format == output.JSONL {
		return nil
	}
	if err := renderLifecycle(cmd, options.format, result); err != nil {
		return err
	}
	if options.format == output.Table && operation == machineOpCreate && !f.dryRun && !result.Stopped && strings.TrimSpace(result.Machine) != "" {
		cliName := "sw"
		if root := cmd.Root(); root != nil && strings.TrimSpace(root.Name()) != "" {
			cliName = root.Name()
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Next: %s sh %s | %s status | %s machine destroy %s\n", cliName, result.Machine, cliName, cliName, result.Machine)
		return err
	}
	return nil
}

// submitLifecycle submits the lifecycle Intent for target and reports the Operation it named.
// fresh is false when key already named one.
func submitLifecycle(cmd *cobra.Command, access daemonAccess, operation string, f lifecycleFlags, target, key string, explicit bool) (op contract.Operation, fresh bool, authority string, err error) {
	capName := lifecycleCapabilities[operation]
	if !intentKeyPattern.MatchString(key) {
		return op, false, "", clierror.New("SW_INTENT_KEY", fmt.Sprintf("the key %q for this try is over 128 characters; use a shorter --key", key))
	}
	op, fresh, authority, err = access.submitRoot(cmd.Context(), capName, key, explicit, f.arguments(target))
	if err != nil {
		return op, false, "", refusedAt(err)
	}
	verb := "Accepted"
	if !fresh {
		verb = "Following"
	}
	_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "%s %s: %s %s (%s, key %s)\n", verb, op.ID, operation, target, capName, key)
	return op, fresh, authority, nil
}

// followLifecycle follows one lifecycle Operation on the terminal until it settles.
func followLifecycle(cmd *cobra.Command, options *globalOptions, client daemonClient, opID, authority, target string) (cliLifecycleResult, error) {
	entry := func(_ string, data json.RawMessage) error {
		if options.format == output.JSONL {
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "%s\n", data)
			return err
		}
		var e lifecycleEntry
		if options.format == output.Table && json.Unmarshal(data, &e) == nil && e.Intent == "progress" && e.Stage != "done" {
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "sw: %s → %s (%d/%d)\n", target, e.Stage, e.Completed+1, e.Total)
		}
		return nil
	}
	settled, err := followWithTwoStageInterrupt(cmd.Context(), cmd, client, opID, authority, entry, askLifecycle(cmd, client))
	if err != nil {
		return cliLifecycleResult{}, refusedAt(err)
	}
	return lifecycleResult(cmd.Context(), client, settled)
}

func askLifecycle(cmd *cobra.Command, client daemonClient) func(contract.Operation, string, *contract.Interaction) error {
	return func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction != nil {
			return errAskPending(waiting, attempt, hintContextFor(cmd, client))
		}
		return askInTerminal(cmd, client, waiting, attempt)
	}
}

func lifecycleResult(ctx context.Context, client daemonClient, op contract.Operation) (cliLifecycleResult, error) {
	var settled struct {
		Machine struct {
			Result cliLifecycleResult `json:"result"`
		} `json:"machine"`
		Error *contract.ErrorDetail `json:"error"`
	}
	if op.State != contract.OperationStateSucceeded {
		op, _, _ = client.hydrateOutputPointer(ctx, op)
		if op.Result != nil {
			data, err := json.Marshal(*op.Result)
			if err != nil {
				return cliLifecycleResult{}, err
			}
			if err := json.Unmarshal(data, &settled); err != nil {
				return cliLifecycleResult{}, err
			}
		}
		if settled.Error != nil && settled.Error.Message != "" {
			return settled.Machine.Result, (&daemonRefusal{operation: op.ID, detail: *settled.Error}).asCLIError()
		}
		return settled.Machine.Result, clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	op, err := client.hydrateOperation(ctx, op, "machine")
	if err != nil {
		return cliLifecycleResult{}, err
	}
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return cliLifecycleResult{}, err
		}
		if err := json.Unmarshal(data, &settled); err != nil {
			return cliLifecycleResult{}, err
		}
	}
	return settled.Machine.Result, nil
}

func renderLifecycle(cmd *cobra.Command, format output.Format, result cliLifecycleResult) error {
	noColor := false
	if cmd != nil {
		if v, err := cmd.Flags().GetBool("no-color"); err == nil && v {
			noColor = true
		} else if root := cmd.Root(); root != nil {
			if v, err := root.PersistentFlags().GetBool("no-color"); err == nil && v {
				noColor = true
			}
		}
	}
	if structured(format) {
		return encodeOutput(cmd.OutOrStdout(), format, result)
	}
	var line strings.Builder
	if result.Branch != "" {
		fmt.Fprintf(&line, "%s %s for branch %s", result.Action, result.Machine, result.Branch)
	} else {
		action := result.Action
		if action == "" {
			action = "created"
		}
		fmt.Fprintf(&line, "%s %s", action, result.Machine)
	}
	if result.Source != "" {
		fmt.Fprintf(&line, " from %s", result.Source)
	}
	if result.Seed != "" {
		label := "seed"
		if result.Offline {
			label = "offline seed"
		}
		fmt.Fprintf(&line, " (%s %s)", label, result.Seed)
	}
	if result.MemoryMiB > 0 {
		fmt.Fprintf(&line, " (capped at %d MiB)", result.MemoryMiB)
	}
	if result.Snapshot != "" {
		fmt.Fprintf(&line, " (snapshot %s", result.Snapshot)
		if len(result.RemovedSnapshots) > 0 {
			fmt.Fprintf(&line, ", removed %s", strings.Join(result.RemovedSnapshots, " "))
		}
		line.WriteString(")")
	}
	if result.Database != "" {
		fmt.Fprintf(&line, "\ndatabase: %s", result.Database)
	}
	if result.Stopped {
		fmt.Fprintf(&line, "\nmachine stopped after the failure")
	}
	if len(result.Resumed) > 0 {
		fmt.Fprintf(&line, "\nresumed: skipped %s (already done for this branch)", strings.Join(result.Resumed, ", "))
	}
	if result.Companion != "" {
		fmt.Fprintf(&line, "\ncompanion: %s", result.Companion)
	}
	if result.AWS != "" {
		fmt.Fprintf(&line, "\naws: %s", result.AWS)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), line.String()); err != nil {
		return err
	}
	return renderRepoSelections(cmd.OutOrStdout(), noColor, selectionsOf(result))
}

func selectionsOf(result cliLifecycleResult) []cliRepoSelection {
	if len(result.Repositories) > 0 || len(result.Branches) == 0 {
		return result.Repositories
	}
	var out []cliRepoSelection
	for _, group := range result.Branches {
		row := cliRepoSelection{Requested: group.Requested, Selected: group.Selected, Commit: "-", Source: group.Source,
			RefSource: group.RefSource, FallbackReason: group.FallbackReason}
		if len(group.Repositories) == 0 {
			row.Path = fmt.Sprintf("(%d repositories)", group.Count)
			out = append(out, row)
			continue
		}
		for _, path := range group.Repositories {
			row.Path = path
			out = append(out, row)
		}
	}
	return out
}

func renderRepoSelections(out io.Writer, noColor bool, selections []cliRepoSelection) error {
	if len(selections) == 0 {
		return nil
	}
	table := output.NewHumanTable(out, noColor, "REPOSITORY", "REQUESTED", "SELECTED", "COMMIT", "SOURCE", "REF", "REASON")
	for _, item := range selections {
		table.AddRow(item.Path, item.Requested, item.Selected, shortCommit(item.Commit), item.Source,
			orDash(item.RefSource), orDash(item.FallbackReason))
	}
	return table.Render()
}

func buildMachineCreatePlan(cmd *cobra.Command, operation string, f lifecycleFlags, target string) (mutationPlan, string, error) {
	params := f.arguments(target)
	resolvedTarget, _ := params["machine"].(string)
	if strings.TrimSpace(resolvedTarget) == "" {
		resolvedTarget = strings.TrimSpace(target)
	}

	parts := []string{cliBinaryName(cmd), "machine", operation, shellQuoteArg(strings.TrimSpace(target))}
	for _, flag := range []struct{ name, val string }{
		{"--instance", f.instance},
		{"--branch", f.branch},
		{"--from", f.from},
		{"--from-snapshot", f.fromSnapshot},
		{"--seed", f.seed},
		{"--resource-profile", f.resourceProfile},
	} {
		if flag.val != "" {
			parts = append(parts, flag.name, shellQuoteArg(flag.val))
		}
	}
	if f.ttlSet {
		parts = append(parts, "--ttl", f.ttl.String())
		if f.ttlFixed {
			parts = append(parts, "--ttl-fixed")
		}
	}
	if f.memoryMiB != 0 {
		parts = append(parts, "--memory-mib", strconv.Itoa(f.memoryMiB))
	}
	if len(f.metadata) > 0 {
		keys := make([]string, 0, len(f.metadata))
		for k := range f.metadata {
			if f.ttlSet && (k == "sw.ttl_seconds" || k == "sw.ttl_mode") {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, "--metadata", shellQuoteArg(fmt.Sprintf("%s=%v", k, f.metadata[k])))
		}
	}
	for _, flag := range []struct {
		name string
		on   bool
	}{
		{"--offline", f.offline},
		{"--resume", f.resume},
		{"--refresh-db", f.refreshDB},
		{"--no-credentials", f.noCredentials},
		{"--no-agent-credentials", f.noAgentCredentials},
		{"--repair", f.repair},
		{"--dry-run", f.dryRun},
	} {
		if flag.on {
			parts = append(parts, flag.name)
		}
	}
	baseCmd := strings.Join(parts, " ")
	plan, err := buildMutationPlan("machine "+operation, lifecycleCapabilities[operation], resolvedTarget, params, baseCmd, nil)
	if err != nil {
		return mutationPlan{}, "", err
	}
	return plan, baseCmd + " --plan", nil
}
