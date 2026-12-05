package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type offloadAdviseRequest struct {
	Workload              string   `json:"workload,omitempty" yaml:"workload,omitempty"`
	Command               string   `json:"command,omitempty" yaml:"command,omitempty"`
	Instance              string   `json:"instance,omitempty" yaml:"instance,omitempty"`
	Mode                  string   `json:"mode,omitempty" yaml:"mode,omitempty"`
	MemoryMiB             int64    `json:"memory_mib,omitempty" yaml:"memory_mib,omitempty"`
	Tags                  []string `json:"tags,omitempty" yaml:"tags,omitempty"`
	Shards                int      `json:"shards,omitempty" yaml:"shards,omitempty"`
	EstimatedDurationSecs int      `json:"estimated_duration_secs,omitempty" yaml:"estimated_duration_secs,omitempty"`
	WorkloadShape         string   `json:"workload_shape,omitempty" yaml:"workload_shape,omitempty"`
	Residency             string   `json:"residency,omitempty" yaml:"residency,omitempty"`
	NeedsVPN              bool     `json:"needs_vpn,omitempty" yaml:"needs_vpn,omitempty"`
	AllowPayg             bool     `json:"allow_payg,omitempty" yaml:"allow_payg,omitempty"`
	BudgetPerHour         *float64 `json:"budget_per_hour,omitempty" yaml:"budget_per_hour,omitempty"`
	BoundTarget           string   `json:"bound_target,omitempty" yaml:"bound_target,omitempty"`
}

type offloadAdvice struct {
	Decision         string        `json:"decision" yaml:"decision"`
	Instance         string        `json:"instance,omitempty" yaml:"instance,omitempty"`
	BillingModel     string        `json:"billing_model,omitempty" yaml:"billing_model,omitempty"`
	EstimatedCostUSD *float64      `json:"estimated_cost_usd,omitempty" yaml:"estimated_cost_usd,omitempty"`
	NeedsApproval    bool          `json:"needs_approval,omitempty" yaml:"needs_approval,omitempty"`
	HostPressure     *hostPressure `json:"host_pressure,omitempty" yaml:"host_pressure,omitempty"`
	Reason           string        `json:"reason,omitempty" yaml:"reason,omitempty"`
	NextAction       string        `json:"next_action,omitempty" yaml:"next_action,omitempty"`
	Summary          string        `json:"summary,omitempty" yaml:"summary,omitempty"`
}

type offloadAdviseResult struct {
	Request offloadAdviseRequest `json:"request" yaml:"request"`
	Advice  offloadAdvice        `json:"advice" yaml:"advice"`
}

type offloadStepSummary struct {
	Key        string `json:"key" yaml:"key"`
	Capability string `json:"capability" yaml:"capability"`
	Operation  string `json:"operation" yaml:"operation"`
	State      string `json:"state" yaml:"state"`
	Status     *int   `json:"status,omitempty" yaml:"status,omitempty"`
}

type offloadRunResult struct {
	Action       string               `json:"action,omitempty" yaml:"action,omitempty"`
	Decision     string               `json:"decision" yaml:"decision"`
	Strategy     string               `json:"strategy,omitempty" yaml:"strategy,omitempty"`
	Workload     string               `json:"workload,omitempty" yaml:"workload,omitempty"`
	Instance     string               `json:"instance,omitempty" yaml:"instance,omitempty"`
	Target       string               `json:"target,omitempty" yaml:"target,omitempty"`
	Context      string               `json:"context,omitempty" yaml:"context,omitempty"`
	BillingModel string               `json:"billing_model,omitempty" yaml:"billing_model,omitempty"`
	Placement    string               `json:"placement,omitempty" yaml:"placement,omitempty"`
	Shards       int                  `json:"shards,omitempty" yaml:"shards,omitempty"`
	LeaseMinutes int                  `json:"lease_minutes,omitempty" yaml:"lease_minutes,omitempty"`
	Keep         bool                 `json:"keep,omitempty" yaml:"keep,omitempty"`
	Released     bool                 `json:"released,omitempty" yaml:"released,omitempty"`
	Destroyed    bool                 `json:"destroyed,omitempty" yaml:"destroyed,omitempty"`
	ExitStatus   *int                 `json:"exit_status,omitempty" yaml:"exit_status,omitempty"`
	Reason       string               `json:"reason,omitempty" yaml:"reason,omitempty"`
	NextAction   string               `json:"next_action,omitempty" yaml:"next_action,omitempty"`
	Steps        []offloadStepSummary `json:"steps,omitempty" yaml:"steps,omitempty"`
	DryRun       bool                 `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

func newOffloadCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	if commandRunner == nil {
		commandRunner = runner.ExecRunner{}
	}
	cmd := &cobra.Command{
		Use:   "offload",
		Short: "Route and execute repo workloads locally or on remote Somewhere compute",
		Long: "Advise and run repo-agnostic workloads defined in .somewhere/workloads.yaml or passed after `--`, " +
			"consulting swd's live host pressure and placement advisor (compute.advise.v1) and executing " +
			"durable remote offloads via swd's offload.run.v1.",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
	}
	cmd.AddCommand(
		newOffloadAdviseCommand(options, daemon, commandRunner),
		newOffloadRunCommand(options, daemon, commandRunner, false),
		newOffloadRunCommand(options, daemon, commandRunner, true),
		newBoundSandboxStatusCommand(options, commandRunner, "Show the current worktree's bound remote offload/dev sandbox"),
		newBoundSandboxDownCommand(options, daemon, commandRunner, "Destroy the bound remote offload/dev sandbox and clear its local binding", "offload"),
	)
	return cmd
}

func resolveWorkloadSpec(manifestPath, workload string) (workloadSpec, error) {
	var manifest *workloadManifest
	var err error
	if strings.TrimSpace(manifestPath) != "" {
		manifest, err = loadWorkloadManifest(manifestPath)
		if err != nil {
			return workloadSpec{}, err
		}
	} else if discovered, ok, discErr := discoverWorkloadManifest(""); discErr == nil && ok {
		manifest, _ = loadWorkloadManifest(discovered)
	}
	if workload == "" || manifest == nil {
		return workloadSpec{}, nil
	}
	spec, ok := manifest.Workloads[workload]
	if !ok {
		return workloadSpec{}, clierror.New("SW_OFFLOAD_WORKLOAD_NOT_FOUND", fmt.Sprintf("workload %q not found in .somewhere/workloads.yaml", workload))
	}
	if strings.TrimSpace(spec.RepoDir) == "" && strings.TrimSpace(manifest.RepoDir) != "" {
		spec.RepoDir = manifest.RepoDir
	}
	return spec, nil
}

// sanitizeCommandHead strips secret-like flags before sending command telemetry to forged (Law 8).
func sanitizeCommandHead(argv []string) string {
	var clean []string
	for _, tok := range argv {
		lower := strings.ToLower(tok)
		if strings.HasPrefix(lower, "--token") ||
			strings.HasPrefix(lower, "--secret") ||
			strings.HasPrefix(lower, "--password") ||
			strings.HasPrefix(lower, "--api-key") ||
			strings.Contains(lower, "token=") ||
			strings.Contains(lower, "secret=") {
			continue
		}
		clean = append(clean, tok)
		if len(clean) >= 6 {
			break
		}
	}
	return strings.Join(clean, " ")
}

func callComputeAdvise(cmd *cobra.Command, daemon daemonPaths, req offloadAdviseRequest) (offloadAdvice, error) {
	access, err := daemon.open(cmd)
	if err != nil {
		return offloadAdvice{}, err
	}
	args, err := encodeStructMap(req)
	if err != nil {
		return offloadAdvice{}, err
	}
	key, err := newIntentKey()
	if err != nil {
		return offloadAdvice{}, err
	}
	op, _, authority, err := access.submitRoot(cmd.Context(), capability.ComputeAdviseV1, key, false, args)
	if err != nil {
		return offloadAdvice{}, refusedAt(err)
	}
	settled, err := followWrite(cmd, access, op, authority, nil)
	if err != nil {
		return offloadAdvice{}, refusedAt(err)
	}
	var advice offloadAdvice
	if err := settledFlatResult(cmd.Context(), access.client, settled, &advice); err != nil {
		return offloadAdvice{}, err
	}
	return advice, nil
}

// settledFlatResult decodes a settled Operation whose receipt output is flattened
// directly at the top level of op.Result.
func settledFlatResult(ctx context.Context, client daemonClient, op contract.Operation, into any) error {
	op, _, err := client.hydrateOutputPointer(ctx, op)
	if err != nil && op.State == contract.OperationStateSucceeded {
		return err
	}
	var data []byte
	var result struct {
		Error *contract.ErrorDetail `json:"error"`
	}
	if op.Result != nil {
		var err error
		data, err = json.Marshal(*op.Result)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &result); err != nil {
			return err
		}
	}
	if op.State != contract.OperationStateSucceeded {
		if result.Error != nil {
			return (&daemonRefusal{operation: op.ID, detail: *result.Error}).asCLIError()
		}
		return clierror.New("SW_OPERATION_FAILED", fmt.Sprintf("%s ended %s", op.ID, op.State)).
			WithOperation(op.ID)
	}
	if len(data) == 0 {
		return json.Unmarshal(nil, into)
	}
	return json.Unmarshal(data, into)
}

func encodeStructMap(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var args map[string]any
	if err := json.Unmarshal(raw, &args); err != nil {
		return nil, err
	}
	if args == nil {
		args = map[string]any{}
	}
	return args, nil
}

func isAdvisorUnavailableError(err error) bool {
	if err == nil {
		return false
	}
	var typed *clierror.Error
	if errors.As(err, &typed) {
		switch typed.Code {
		case "SW_DAEMON_NOT_INSTALLED", "SW_DAEMON_UNAVAILABLE", "SW_CAPABILITY_UNKNOWN", "SW_VIEW_UNKNOWN":
			return true
		}
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "unknown view") ||
		strings.Contains(lower, "unknown capability") ||
		strings.Contains(lower, "unknown-capability")
}

func promptOffloadApproval(cmd *cobra.Command, instance, billing string, estCost *float64) (bool, error) {
	if isNonInteractiveCmd(cmd) {
		return false, nil
	}
	tty, ok := openTerminal()
	if !ok {
		return false, nil
	}
	defer func() { _ = tty.Close() }()

	costText := "unknown"
	if estCost != nil {
		costText = fmt.Sprintf("$%.3f/h", *estCost)
	}
	_, _ = fmt.Fprintf(
		cmd.ErrOrStderr(),
		"sw: offload to %s (%s, est. %s) requires pay-as-you-go approval. Allow? [y/N] ",
		instance,
		billing,
		costText,
	)
	line, readErr := bufio.NewReader(tty).ReadString('\n')
	if readErr != nil && len(strings.TrimSpace(line)) == 0 {
		return false, nil
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	default:
		return false, nil
	}
}

func splitWorkloadAndCommand(cmd *cobra.Command, args []string) (string, []string, error) {
	dash := cmd.ArgsLenAtDash()
	if dash < 0 {
		switch len(args) {
		case 0:
			return "", nil, nil
		case 1:
			return strings.TrimSpace(args[0]), nil, nil
		default:
			return "", nil, clierror.New("SW_USAGE", "pass at most one workload name before `--`, and put commands after `--`")
		}
	}
	pre := args[:dash]
	post := args[dash:]
	if len(pre) > 1 {
		return "", nil, clierror.New("SW_USAGE", "pass at most one workload name before `--`")
	}
	workload := ""
	if len(pre) == 1 {
		workload = strings.TrimSpace(pre[0])
	}
	return workload, append([]string(nil), post...), nil
}

func validateOffloadMode(mode string) (string, error) {
	trimmed := strings.TrimSpace(mode)
	switch trimmed {
	case "", "auto", "local", "remote":
		return trimmed, nil
	default:
		return "", clierror.New("SW_USAGE", fmt.Sprintf("invalid --mode %q (expected auto, local, or remote)", mode))
	}
}

func validateOffloadStrategy(strategy string) (string, error) {
	trimmed := strings.TrimSpace(strategy)
	switch trimmed {
	case "", strategySync, strategyOverlay, strategyNone:
		return trimmed, nil
	default:
		return "", clierror.New("SW_USAGE", fmt.Sprintf("invalid --strategy %q (expected sync, overlay, or none)", strategy))
	}
}

func buildAdviseRequest(ctx context.Context, r runner.Runner, workload string, command []string, spec workloadSpec, mode, instance, strategy, residency string, shards int, allowPayg bool, budget *float64) offloadAdviseRequest {
	cmdHead := sanitizeCommandHead(command)
	if cmdHead == "" {
		cmdHead = strings.TrimSpace(spec.Command)
	}
	effResidency := strings.TrimSpace(residency)
	if effResidency == "" {
		effResidency = strings.TrimSpace(spec.Residency)
	}
	effShards := shards
	if effShards <= 0 {
		effShards = spec.Shards
	}
	boundTarget := ""
	if strings.TrimSpace(instance) == "" && strategy != strategyOverlay {
		if st, err := readDevStatus(ctx, r, "", ""); err == nil && st.Bound {
			boundTarget = st.Target
		}
	}
	return offloadAdviseRequest{
		Workload:              workload,
		Command:               cmdHead,
		Instance:              strings.TrimSpace(instance),
		Mode:                  mode,
		MemoryMiB:             spec.MemoryMiB,
		Tags:                  spec.Tags,
		Shards:                effShards,
		EstimatedDurationSecs: spec.EstimatedDurationSecs,
		WorkloadShape:         spec.Shape,
		Residency:             effResidency,
		NeedsVPN:              spec.NeedsVPN,
		AllowPayg:             allowPayg,
		BudgetPerHour:         budget,
		BoundTarget:           boundTarget,
	}
}

func newOffloadAdviseCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var (
		mode, instance, strategy, residency, manifestPath string
		shards                                            int
		allowPayg                                         bool
		budgetPerHour                                     float64
	)
	cmd := &cobra.Command{
		Use:   "advise [workload] [-- <command>...]",
		Short: "Ask swd whether to run a workload locally, reuse a bound sandbox, or offload remotely",
		Args:  cobra.ArbitraryArgs,
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			checkedMode, err := validateOffloadMode(mode)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			workload, command, err := splitWorkloadAndCommand(cmd, args)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var budget *float64
			if cmd.Flags().Changed("budget-per-hour") {
				v := budgetPerHour
				budget = &v
			}
			spec, err := resolveWorkloadSpec(manifestPath, workload)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			req := buildAdviseRequest(cmd.Context(), commandRunner, workload, command, spec, checkedMode, instance, strategy, residency, shards, allowPayg, budget)
			advice, err := callComputeAdvise(cmd, daemon, req)
			if err != nil {
				if isAdvisorUnavailableError(err) && checkedMode == "local" {
					advice = offloadAdvice{Decision: "local", Instance: "local", BillingModel: "local_free", Reason: "daemon unavailable; falling back to local mode"}
				} else {
					return printRefusal(cmd, options.format, err)
				}
			}
			if strings.TrimSpace(instance) != "" {
				advice.Instance = strings.TrimSpace(instance)
				if advice.Decision == "reuse_bound" {
					advice.Decision = "remote"
				}
			}
			res := offloadAdviseResult{Request: req, Advice: advice}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if options != nil && options.format == output.Quiet {
				return nil
			}
			return renderOffloadAdvice(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "", "Routing mode: auto, local, or remote")
	cmd.Flags().StringVar(&instance, "instance", "", "Explicit provider instance override")
	cmd.Flags().StringVar(&strategy, "strategy", "", "Sync strategy: sync, overlay, or none")
	cmd.Flags().IntVar(&shards, "shards", 0, "Parallel shard count (>1 implies fanout)")
	cmd.Flags().StringVar(&residency, "residency", "", "Required data-residency zone (for example eu, local, us)")
	cmd.Flags().BoolVar(&allowPayg, "allow-payg", false, "Allow pay-as-you-go providers when local/included_pool cannot fit")
	cmd.Flags().Float64Var(&budgetPerHour, "budget-per-hour", 0, "Maximum hourly spend in provider currency")
	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Explicit path to .somewhere/workloads.yaml")
	return cmd
}

func renderOffloadAdvice(w io.Writer, res offloadAdviseResult) error {
	adv := res.Advice
	target := adv.Instance
	if target == "" {
		target = "-"
	}
	billing := adv.BillingModel
	if billing == "" {
		billing = "-"
	}
	if _, err := fmt.Fprintf(w, "decision=%s instance=%s billing=%s", adv.Decision, target, billing); err != nil {
		return err
	}
	if adv.EstimatedCostUSD != nil {
		if _, err := fmt.Fprintf(w, " est_usd_h=$%.4f", *adv.EstimatedCostUSD); err != nil {
			return err
		}
	}
	if adv.NeedsApproval {
		if _, err := fmt.Fprint(w, " needs_approval=true"); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return err
	}
	if adv.HostPressure != nil {
		if _, err := fmt.Fprintf(w, "host: band=%s cpu_load=%.2f mem_available=%dMiB heavy_jobs=%d\n",
			adv.HostPressure.Band, adv.HostPressure.CPULoadRatio, adv.HostPressure.MemAvailableMiB, adv.HostPressure.ActiveHeavyJobs); err != nil {
			return err
		}
	}
	if adv.Reason != "" {
		if _, err := fmt.Fprintf(w, "reason: %s\n", adv.Reason); err != nil {
			return err
		}
	}
	if adv.NextAction != "" {
		if _, err := fmt.Fprintf(w, "next: %s\n", adv.NextAction); err != nil {
			return err
		}
	}
	return nil
}
