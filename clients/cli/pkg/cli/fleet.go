package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/dashboard"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/spf13/cobra"
)

// FleetService produces snapshots and performs actions for dashboard and local fleet tests.
type FleetService interface {
	Snapshot(context.Context) (dashboard.FleetSnapshot, error)
	Act(ctx context.Context, host, machineName, action string) (dashboard.ActionResult, error)
	ActOn(ctx context.Context, host, machineName, action string, pid int) (dashboard.ActionResult, error)
}

// FleetFactory builds this host's fleet service: forge fleet --local's read, the dashboard's
// Kill and forged's provider.
type FleetFactory func(config.Config) (FleetService, error)

// daemonPaths is where a command finds forged: its socket, and the directory root Intents
// are persisted in before they are sent.
type daemonPaths struct {
	socket          string
	store           string
	stateDir        string
	intents         string
	contextName     string
	explicitContext string
	options         *globalOptions
	hostDiagCollect func(context.Context) hostDiagFacts
}

// open is the daemon as one command reaches it, with every persisted root Intent whose
// answer was lost reconciled first and reported on the command's error stream.
func (p daemonPaths) open(cmd *cobra.Command) (daemonAccess, error) {
	return p.openAtDir(cmd, commandWorkingDir(cmd))
}

// openAtDir opens forged with Context resolved once against workDir using strict precedence:
// Dependencies.ContextName > --context > SOMEWHERE_CONTEXT > SOMEWHERE_CONTEXT > directory mapping > active/default_context > "default".
func (p daemonPaths) openAtDir(cmd *cobra.Command, workDir string) (daemonAccess, error) {
	access := newDaemonAccess(p.socket, p.intents, cmd.ErrOrStderr())
	access.hostDiagCollect = p.hostDiagCollect
	ctxName := p.resolveContextAtDir(cmd, workDir)
	access.contextName = ctxName
	if ctxName != "" && ctxName != "default" {
		access.client = access.client.withContext(ctxName)
	}
	if err := access.reconcile(cmd.Context()); err != nil {
		return access, refusedAt(err)
	}
	return access, nil
}

// clientForCmd opens a daemon client bound to the resolved active Context without
// running root-Intent reconciliation.
func (p daemonPaths) clientForCmd(cmd *cobra.Command) daemonClient {
	client := newDaemonClient(p.socket)
	workDir := ""
	if cmd != nil {
		workDir = commandWorkingDir(cmd)
	}
	ctxName := p.resolveContextAtDir(cmd, workDir)
	if ctxName != "" && ctxName != "default" {
		client = client.withContext(ctxName)
	}
	return client
}

func hasExplicitContextFlag(cmd *cobra.Command, p daemonPaths) bool {
	if strings.TrimSpace(p.explicitContext) != "" {
		return true
	}
	if cmd == nil {
		return false
	}
	root := cmd.Root()
	flag := root.PersistentFlags().Lookup("context")
	if flag == nil && root == cmd {
		flag = cmd.Flags().Lookup("context")
	}
	return flag != nil && flag.Changed && strings.TrimSpace(flag.Value.String()) != ""
}

func (p daemonPaths) resolveContextAtDir(cmd *cobra.Command, workDir string) string {
	explicit := strings.TrimSpace(p.explicitContext)
	if explicit == "" && cmd != nil {
		root := cmd.Root()
		flag := root.PersistentFlags().Lookup("context")
		if flag == nil && root == cmd {
			flag = cmd.Flags().Lookup("context")
		}
		if flag != nil && flag.Changed && strings.TrimSpace(flag.Value.String()) != "" {
			explicit = strings.TrimSpace(flag.Value.String())
		}
	}
	if p.options != nil {
		return p.options.resolveContextOnce(explicit, workDir)
	}
	return resolveActiveContext(explicit, workDir, nil)
}

const defaultFleetRefreshWaitSeconds = 15

func resolveFleetReadOptions(fresh bool, maxAgeFlag string) (fleetReadOptions, error) {
	trimmed := strings.TrimSpace(maxAgeFlag)
	if fresh && trimmed != "" {
		return fleetReadOptions{}, clierror.New(
			"SW_FLEET_FRESH_CONFLICT",
			"--fresh and --max-age cannot be used together",
		).WithHint("Use --fresh for an immediate live refresh (--max-age 0s), or --max-age <duration>.")
	}
	if fresh {
		zero := 0
		wait := defaultFleetRefreshWaitSeconds
		return fleetReadOptions{MaxAge: &zero, Wait: &wait}, nil
	}
	if trimmed == "" {
		return fleetReadOptions{}, nil
	}
	duration, err := time.ParseDuration(trimmed)
	if err != nil {
		return fleetReadOptions{}, clierror.New(
			"SW_FLEET_MAX_AGE_INVALID",
			"--max-age must be a non-negative duration such as 0s, 30s, or 5m",
		).WithCause(err)
	}
	if duration < 0 {
		return fleetReadOptions{}, clierror.New(
			"SW_FLEET_MAX_AGE_INVALID",
			"--max-age must be a non-negative duration such as 0s, 30s, or 5m",
		)
	}
	secs := int(duration / time.Second)
	wait := defaultFleetRefreshWaitSeconds
	return fleetReadOptions{MaxAge: &secs, Wait: &wait}, nil
}

func newFleetCommand(options *globalOptions, factory FleetFactory, daemon daemonPaths) *cobra.Command {
	var local bool
	var fresh bool
	var allContexts bool
	var maxAge string
	command := &cobra.Command{
		Use:     "fleet",
		Aliases: []string{"ls", "list"},
		Short:   "List the machines of this host and of every enrolled Somewhere daemon",
		Long: `Reads the machines View from swd, the Somewhere daemon, over its socket; the first connection starts it. The View is the catalogue: this daemon's machines, read through its provider, and every enrolled authority's, replicated over the tailnet, each with its owner and when the owner was last seen. A host's status is its coverage in the View, so one unreachable daemon never hides the others; sw daemon enroll adds a host.

A machine marked unaccounted is live work the daemon never started, such as one running when a new daemon first started on an empty store; sw fleet adopt takes it into the daemon's account as it is, without starting or stopping it.

--fresh forces an immediate live refresh in swd (max_age=0) and waits for fresh inventory before returning; --max-age accepts a duration such as 30s, 0s, or 5m and triggers a refresh only when cached observations are older than that threshold.

--all-contexts shows machines and issues across every configured workspace context (for human socket owners).

--local prints only this host's record, read here through the provider rather than from the daemon.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if allContexts && hasExplicitContextFlag(cmd, daemon) {
				return clierror.New("SW_CONTEXT_CONFLICT", "--all-contexts and --context cannot be used together")
			}
			readOpts, err := resolveFleetReadOptions(fresh, maxAge)
			if err != nil {
				return err
			}
			readOpts.AllContexts = allContexts
			if local {
				return localFleet(cmd, options, factory, daemon)
			}
			access, err := daemon.open(cmd)
			if err != nil {
				return err
			}
			view, err := access.machinesWithOptions(cmd.Context(), readOpts)
			if err != nil {
				return err
			}
			localName := localHostName(options.config)
			snapshot, sources := view.sourcedSnapshot(localName, version.Current().Version, time.Now())
			if options.format == output.Quiet {
				return nil
			}
			if structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, fleetSnapshotContract(snapshot))
			}
			owners, err := access.ownerNames(cmd.Context(), view.owners(sources))
			if err != nil {
				return err
			}
			for i := range owners {
				if i < len(sources) {
					if !replicated(sources[i]) && sources[i] != "" && sources[i] != "local" {
						owners[i].instance = sources[i]
					}
					if entry, ok := view.coverage[sources[i]]; ok {
						entryCopy := entry
						owners[i].coverage = &entryCopy
					}
				}
			}
			alerts := access.fleetAlerts(cmd.Context())
			renderFleetAlerts(cmd.OutOrStdout(), alerts)
			if daemonIssues, ok := access.fleetIssuesWithOptions(cmd.Context(), readOpts); ok {
				snapshot.Issues = daemonIssues
			} else {
				snapshot.Issues = dashboard.DeriveFleetIssues(snapshot, toFleetAlertInputs(alerts))
			}
			return renderFleet(cmd, options, snapshot, owners)
		},
	}
	command.Flags().BoolVar(&local, "local", false, "Report only this host, read here through the provider")
	command.Flags().BoolVar(&fresh, "fresh", false, "Force a live inventory refresh in swd before returning (shorthand for --max-age 0s)")
	command.Flags().BoolVar(&allContexts, "all-contexts", false, "Show machines and issues across all configured workspace contexts")
	command.Flags().StringVar(&maxAge, "max-age", "", "Maximum acceptable cached inventory age (e.g. 0s, 30s, 5m); triggers a live refresh if older")
	for _, action := range []string{dashboard.ActionWake, dashboard.ActionSleep, dashboard.ActionAdopt} {
		command.AddCommand(newFleetActionCommand(options, daemon, action))
	}
	command.AddCommand(
		newFleetConvergeCommand(options, daemon),
		newFleetQuarantineCommand(options, daemon),
		newFleetDecisionsCommand(options, daemon),
		newFleetApproveCommand(options, daemon),
		newFleetSnoozeCommand(options, daemon),
	)
	return command
}

// localFleet is forge fleet --local: this host's record from an injected FleetFactory
// or from forged's machines View filtered to the local host.
func localFleet(cmd *cobra.Command, options *globalOptions, factory FleetFactory, daemon daemonPaths) error {
	var (
		snapshot dashboard.FleetSnapshot
		err      error
	)
	if factory != nil {
		service, factoryErr := factory(options.config)
		if factoryErr != nil {
			return factoryErr
		}
		snapshot, err = service.Snapshot(cmd.Context())
	} else {
		reads := dashboardFleet{
			daemon:    daemon,
			report:    cmd.ErrOrStderr(),
			localName: localHostName(options.config),
			version:   version.Current().Version,
			localOnly: true,
			now:       time.Now,
		}
		snapshot, err = reads.Snapshot(cmd.Context())
	}
	if err != nil {
		return err
	}
	if len(snapshot.Hosts) == 0 {
		return clierror.New("SW_FLEET_LOCAL_UNAVAILABLE", "this host produced no fleet record")
	}
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, snapshot.Hosts[0])
	}
	if len(snapshot.Issues) == 0 {
		snapshot.Issues = dashboard.DeriveFleetIssues(snapshot, nil)
	}
	return renderFleet(cmd, options, snapshot, nil)
}

// fleetCapabilities are the capabilities wake, sleep and adopt submit.
var fleetCapabilities = map[string]string{dashboard.ActionWake: capability.MachineStartV1, dashboard.ActionSleep: capability.MachineStopV1, dashboard.ActionAdopt: capability.MachineAdoptV1}

// newFleetActionCommand wakes, sleeps or adopts one machine on any fleet host: a
// machine.start.v1, machine.stop.v1 or machine.adopt.v1 Intent to forged, with the
// machine's resource Generation from the machines View as its precondition. It prints the
// Operation at once, then follows its journal until it settles, unless --no-wait.
func newFleetActionCommand(options *globalOptions, daemon daemonPaths, action string) *cobra.Command {
	var host, key string
	var noWait bool
	command := &cobra.Command{
		Use: action + " <machine>",
		Short: map[string]string{
			dashboard.ActionWake: "Start a sleeping machine on any fleet host", dashboard.ActionSleep: "Stop a running machine on any fleet host",
			dashboard.ActionAdopt: "Take a machine sw fleet marks unaccounted into its daemon's account, as it is",
		}[action],
		Long: `Submits ` + fleetCapabilities[action] + ` to swd for the machine the daemon's machines View names, with its
resource Generation as the precondition, prints the Operation at once and follows its journal until it settles.
-o jsonl prints the journal entries as they arrive and -o json the settled Operation. --key names the Intent:
the same command run again with the same key follows the Operation that key already names and never submits twice.`,
		Args:        cobra.ExactArgs(1),
		Annotations: map[string]string{streamsAnnotation: "true"},
		RunE: func(cmd *cobra.Command, args []string) error {
			printed, err := runFleetAction(cmd, options, daemon, action, args[0], host, key, noWait)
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

// runFleetAction submits and follows the Intent, and reports whether it printed the
// Operation as the structured result, which then carries any failure itself.
func runFleetAction(cmd *cobra.Command, options *globalOptions, daemon daemonPaths, action, name, host, key string, noWait bool) (bool, error) {
	explicit := key != ""
	if explicit && !intentKeyPattern.MatchString(key) {
		return false, clierror.New("SW_INTENT_KEY", "--key takes 1 to 128 letters, digits, dots, dashes and underscores, starting with a letter or digit")
	}
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return false, err
		}
	}
	access, err := daemon.open(cmd)
	if err != nil {
		return false, err
	}
	access = access.withWriteIntent()
	ctx := cmd.Context()
	capability := fleetCapabilities[action]
	op, row, accepted, authority, err := access.submitAction(ctx, localHostName(options.config), action, name, host, key, explicit)
	if err != nil {
		return false, err
	}
	out, errOut := cmd.OutOrStdout(), cmd.ErrOrStderr()
	announce := out
	if options.format != output.Table {
		announce = errOut
	}
	verb := "Accepted"
	if !accepted {
		verb = "Following"
	}
	_, _ = fmt.Fprintf(announce, "%s %s: %s %s on %s (%s, key %s)\n", verb, op.ID, action, row.Machine, row.Host, capability, key)
	if op.Authority.Daemon != "" && op.Authority.Daemon != authority {
		_, _ = fmt.Fprintf(announce, "%s owns it and decided it; this daemon follows it from its replica\n", op.Authority.Daemon)
	}
	if noWait {
		if structured(options.format) || options.format == output.JSONL {
			return true, encodeOutput(out, jsonForStream(options.format), op)
		}
		return false, nil
	}
	var entry func(string, json.RawMessage) error
	if options.format == output.JSONL {
		entry = func(_ string, data json.RawMessage) error {
			_, err := fmt.Fprintf(out, "%s\n", data)
			return err
		}
	}
	// An ask is put to the person in the terminal, whichever daemon raised it: an Operation
	// another daemon owns is followed here from the replica, and the answer is relayed.
	settled, err := followWithTwoStageInterrupt(ctx, cmd, access.client, op.ID, authority, entry, func(waiting contract.Operation, attempt string, interaction *contract.Interaction) error {
		if interaction != nil {
			return errAskPending(waiting, attempt, hintContextFor(cmd, access.client))
		}
		return askInTerminal(cmd, access.client, waiting, attempt)
	})
	if err != nil {
		return false, refusedAt(err)
	}
	printed := structured(options.format)
	if printed {
		if err := encodeOutput(out, options.format, settled); err != nil {
			return false, err
		}
	}
	result, err := actionResult(settled, row, action)
	if err != nil {
		return printed, err
	}
	if options.format == output.Table {
		state := "done"
		switch {
		case action == dashboard.ActionAdopt:
			state = "adopted, " + result.State
		case !result.Changed:
			state = "already " + result.State
		}
		_, err = fmt.Fprintf(out, "%s %s on %s: %s\n", action, row.Fleet.Name, row.Host, state)
	}
	return printed, err
}

// submitAction resolves name, on host when given, in the daemon's machines View and
// submits the wake or sleep Intent for that row under key, with its resource Generation as
// the precondition. A machine another daemon owns is submitted here too: the daemon carries
// the Intent to its owner under a proxy, which decides it as the person, and the Operation
// it answers with is the owner's, followed here from the replica. It returns the Operation,
// the row, whether the Operation is new and the daemon the client follows it through.
func (d daemonAccess) submitAction(ctx context.Context, localName, action, name, host, key string, explicit bool) (contract.Operation, viewMachine, bool, string, error) {
	d = d.withWriteIntent()
	view, err := d.machines(ctx)
	if err != nil {
		return contract.Operation{}, viewMachine{}, false, "", err
	}
	row, err := view.resolve(name, host, localName)
	if err != nil {
		return contract.Operation{}, row, false, "", err
	}
	arguments := map[string]any{"machine": row.Machine, "instance": row.ProviderInstance, "resource_generation": row.Resource.Generation}
	op, accepted, authority, err := d.submitRoot(ctx, fleetCapabilities[action], key, explicit, arguments)
	if err != nil {
		return op, row, accepted, authority, refusedAt(err)
	}
	return op, row, accepted, authority, nil
}

// jsonForStream is the format a single document is printed in: -o jsonl prints it as one
// line, as quiet does.
func jsonForStream(format output.Format) output.Format {
	if format == output.JSONL {
		return output.Quiet
	}
	return format
}

// actionResult is the fleet's action result from a settled transition, or the error it
// ended with.
func actionResult(op contract.Operation, row viewMachine, action string) (dashboard.ActionResult, error) {
	result := dashboard.ActionResult{Host: row.Host, Machine: row.Machine, Action: action}
	var settled struct {
		Machine struct {
			Changed bool   `json:"changed"`
			State   string `json:"state"`
		} `json:"machine"`
		Error *contract.ErrorDetail `json:"error"`
	}
	if op.Result != nil {
		data, err := json.Marshal(*op.Result)
		if err != nil {
			return result, err
		}
		if err := json.Unmarshal(data, &settled); err != nil {
			return result, err
		}
	}
	if op.State != contract.OperationStateSucceeded {
		if settled.Error != nil && settled.Error.Message != "" {
			return result, (&daemonRefusal{operation: op.ID, detail: *settled.Error}).asCLIError()
		}
		return result, clierror.New("SW_OPERATION_"+strings.ToUpper(string(op.State)), fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	result.Changed, result.State = settled.Machine.Changed, settled.Machine.State
	return result, nil
}

// hostOwner is who owns a host's machines, when it was last seen, and its source coverage
// freshness, as forge fleet shows it.
type hostOwner struct {
	owner, lastSeen, instance string
	coverage                  *contract.CoverageEntry
}

// peerDisplayNames reads the daemon's peers View best-effort and maps each non-quarantined
// enrolled peer's daemon ID to the first label of its display_name (e.g. "michels-macbook-pro").
func peerDisplayNames(ctx context.Context, client daemonClient) map[string]string {
	if _, peers, err := readPeers(ctx, client); err == nil {
		return peerDisplayNamesFromPeers(peers)
	}
	return map[string]string{}
}

func peerDisplayNamesFromPeers(peers []contract.Peer) map[string]string {
	names := map[string]string{}
	for _, p := range peers {
		if p.Quarantined == nil && deref(p.DisplayName) != "" {
			names[p.Daemon], _, _ = strings.Cut(deref(p.DisplayName), ".")
		}
	}
	return names
}

// ownerNames are, for each host in order, the name of the daemon that owns its machines,
// keyed by the row's owner, and its last-seen age: "this daemon" only when the owner is
// this daemon, else the first label of the enrolled peer's display name, else the last six
// characters of its ID, as its tsnet node is named.
func (d daemonAccess) ownerNames(ctx context.Context, rows []viewMachine) ([]hostOwner, error) {
	self, err := d.client.authority(ctx)
	if err != nil {
		return nil, refusedAt(err)
	}
	names := peerDisplayNames(ctx, d.client)
	out := make([]hostOwner, 0, len(rows))
	for _, row := range rows {
		name := cmpOr(names[row.Owner], shortDaemon(row.Owner))
		if row.Owner == self || row.Owner == "" {
			name = "this daemon"
		}
		seen := "-"
		if row.LastSeen != nil {
			seen = time.Since(*row.LastSeen).Round(time.Second).String() + " ago"
			if row.OwnerFreshness != "" && row.OwnerFreshness != "current" {
				seen += " (" + row.OwnerFreshness + ")"
			}
		}
		out = append(out, hostOwner{owner: name, lastSeen: seen})
	}
	return out, nil
}

func toFleetAlertInputs(alerts []fleetAlert) []dashboard.FleetAlertInput {
	if len(alerts) == 0 {
		return nil
	}
	out := make([]dashboard.FleetAlertInput, 0, len(alerts))
	for _, a := range alerts {
		out = append(out, dashboard.FleetAlertInput{
			Code:     a.Code,
			Severity: dashboard.SeverityCritical,
			Subject:  a.Subject,
			Message:  a.Message,
			Hint:     a.Hint,
		})
	}
	return out
}

func renderFleetAlerts(out io.Writer, alerts []fleetAlert) {
	if len(alerts) == 0 {
		return
	}
	for _, alert := range alerts {
		line := alert.Message
		if alert.Subject != "" && !strings.Contains(line, alert.Subject) {
			line += " (" + alert.Subject + ")"
		}
		_, _ = fmt.Fprintf(out, "ALERT [%s]: %s\n", alert.Code, line)
		if alert.Hint != "" {
			_, _ = fmt.Fprintf(out, "  action: %s\n", alert.Hint)
		}
	}
	_, _ = fmt.Fprintln(out)
}

func snapshotShowsContextColumn(snapshot dashboard.FleetSnapshot) bool {
	seen := map[string]struct{}{}
	for _, host := range snapshot.Hosts {
		for _, m := range host.Machines {
			ctx := strings.TrimSpace(m.Context)
			if ctx != "" && ctx != "default" {
				return true
			}
			if ctx != "" {
				seen[ctx] = struct{}{}
			}
		}
	}
	return len(seen) > 1
}

// renderFleet prints each host and its machines; with owners, each machine's owner and its
// owner's last-seen age too.
func renderFleet(cmd *cobra.Command, options *globalOptions, snapshot dashboard.FleetSnapshot, owners []hostOwner) error {
	out := cmd.OutOrStdout()
	now := time.Now()
	showContext := snapshotShowsContextColumn(snapshot)
	for index, host := range snapshot.Hosts {
		if index > 0 {
			_, _ = fmt.Fprintln(out)
		}
		var instance string
		var coverage *contract.CoverageEntry
		if owners != nil && index < len(owners) {
			instance = owners[index].instance
			coverage = owners[index].coverage
		}
		label := host.Name
		if instance != "" {
			label += " [" + instance + "]"
		}
		if host.Local {
			label += " (this host)"
		}
		details := []string{}
		if host.Backend != "" {
			details = append(details, host.Backend)
		}
		if host.SwVersion != "" {
			details = append(details, "sw "+host.SwVersion)
		}
		if host.Gateway != "" {
			details = append(details, "gateway "+host.Gateway)
		}
		counts := host.Count()
		details = append(details, fmt.Sprintf("%d running, %d stopped", counts.Running, counts.Stopped))
		header := fmt.Sprintf("%s: %s", label, strings.Join(details, ", "))
		if badge := formatCoverageBadge(coverage, now); badge != "" {
			header += " " + badge
		}
		_, _ = fmt.Fprintln(out, header)
		if host.Warning != "" {
			_, _ = fmt.Fprintf(out, "  warning: %s\n", host.Warning)
		}
		if host.Error != "" {
			_, _ = fmt.Fprintf(out, "  error: %s\n", host.Error)
			continue
		}
		if len(host.Machines) == 0 {
			cliName := "sw"
			if cmd != nil && cmd.Root() != nil && strings.TrimSpace(cmd.Root().Name()) != "" {
				cliName = cmd.Root().Name()
			}
			_, _ = fmt.Fprintf(out, "  no machines (run '%s up' in a project directory or '%s machine create <name>' to create one)\n", cliName, cliName)
			continue
		}
		columns := []string{"MACHINE", "PROVIDER"}
		if showContext {
			columns = append(columns, "CONTEXT")
		}
		columns = append(columns, "STATE", "IDLE", "FORGE", "TITLE")
		if owners != nil {
			columns = append(columns, "OWNER", "LAST SEEN")
		}
		writer := output.NewHumanTable(out, options.noColor, columns...)
		for _, item := range host.Machines {
			state := item.State
			if item.Stuck {
				state += " (stuck " + item.StuckFor + ")"
			}
			if item.Unaccounted {
				state += " (unaccounted)"
			}
			idle := item.Idle
			if item.SleepAction == machineSleepWouldStop {
				idle += " (sleeping soon)"
			}
			swVersion := guestinfo.RememberedVersion(item.SwVersion, item.ForgeVerifiedAt, item.SwDrift, time.Now())
			// A remembered drifted companion already reads "(drift, synced …)".
			if item.VersionStatus == "drift" && !item.SwDrift {
				swVersion += " (drift)"
			}
			displayName := item.Name
			if instance != "" && !strings.Contains(displayName, "/") {
				displayName = instance + "/" + displayName
			}
			cells := []string{displayName, item.Provider}
			if showContext {
				cells = append(cells, cmpOr(strings.TrimSpace(item.Context), "default"))
			}
			cells = append(cells, state, idle, swVersion, item.Title)
			if owners != nil {
				var o hostOwner
				if index < len(owners) {
					o = owners[index]
				}
				ownerLabel := cmpOr(o.owner, "-")
				if item.Unaccounted {
					ownerLabel = "unaccounted"
				}
				cells = append(cells, ownerLabel, cmpOr(o.lastSeen, "-"))
			}
			writer.AddRow(cells...)
		}
		if err := writer.Render(); err != nil {
			return err
		}
	}
	if len(snapshot.Hosts) == 0 {
		cliName := "sw"
		if cmd != nil && cmd.Root() != nil && strings.TrimSpace(cmd.Root().Name()) != "" {
			cliName = cmd.Root().Name()
		}
		_, _ = fmt.Fprintf(out, "no hosts (run '%s daemon status' or '%s provider list' to check configured providers)\n", cliName, cliName)
	}
	if len(snapshot.Issues) > 0 {
		var nonAlert []dashboard.FleetIssue
		for _, issue := range snapshot.Issues {
			if issue.Category != dashboard.IssueCategoryAlert {
				nonAlert = append(nonAlert, issue)
			}
		}
		if len(nonAlert) > 0 {
			if options != nil && options.verbose {
				_, _ = fmt.Fprintf(out, "\nAttention (%d):\n", len(nonAlert))
				for _, issue := range nonAlert {
					ctxTag := ""
					if strings.TrimSpace(issue.Context) != "" {
						ctxTag = " [" + strings.TrimSpace(issue.Context) + "]"
					}
					_, _ = fmt.Fprintf(out, "  [%s]%s %s: %s\n", issue.Severity, ctxTag, issue.Title, issue.Detail)
					if issue.Hint != "" {
						_, _ = fmt.Fprintf(out, "    hint: %s\n", issue.Hint)
					}
				}
			} else {
				_, _ = fmt.Fprintf(out, "\nAttention: %d issue(s) (%s; use --verbose for details)\n", len(nonAlert), formatIssueCategoryCounts(nonAlert))
			}
		}
	}
	return nil
}

func formatIssueCategoryCounts(issues []dashboard.FleetIssue) string {
	order := []dashboard.FleetIssueCategory{
		dashboard.IssueCategoryHost,
		dashboard.IssueCategoryMachine,
		dashboard.IssueCategoryDrift,
		dashboard.IssueCategoryResource,
		dashboard.IssueCategoryProvider,
		dashboard.IssueCategoryModule,
		dashboard.IssueCategoryDiagnostic,
	}
	counts := make(map[dashboard.FleetIssueCategory]int, len(order))
	for _, issue := range issues {
		counts[issue.Category]++
	}
	parts := make([]string, 0, len(counts))
	for _, cat := range order {
		if n := counts[cat]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, cat))
		}
	}
	return strings.Join(parts, ", ")
}
