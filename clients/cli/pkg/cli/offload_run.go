package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

func newOffloadRunCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner, forceOverlay bool) *cobra.Command {
	var (
		mode, instance, strategy, repoDir, manifestPath, pullDest, residency string
		artifacts                                                            []string
		shards                                                               int
		keep, allowPayg, dryRun                                              bool
		budgetPerHour                                                        float64
	)
	timeoutFlag := newDurationSecondsFlag(0, "")
	use := "run [workload] [flags] [-- <command>...]"
	short := "Run a workload locally, on a bound sandbox, or on lease-stamped remote compute"
	if forceOverlay {
		use = "overlay [workload] [flags] [-- <command>...]"
		short = "Boot a warm snapshot, overlay local changes, wait for ports, and run a workload"
	}
	cmd := &cobra.Command{
		Use:         use,
		Short:       short,
		Args:        cobra.ArbitraryArgs,
		Annotations: devCommandAnnotations(),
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
			checkedStrategy, err := validateOffloadStrategy(strategy)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			effectiveStrategy := checkedStrategy
			if forceOverlay {
				effectiveStrategy = strategyOverlay
			} else if effectiveStrategy == "" {
				effectiveStrategy = orDefault(spec.Strategy, strategySync)
			}
			effCmd := command
			if len(effCmd) == 0 && strings.TrimSpace(spec.Command) != "" {
				effCmd = []string{"sh", "-c", spec.Command}
			}
			effectiveRepoDir := orDefault(repoDir, spec.RepoDir)
			effectiveArtifacts := artifacts
			if len(effectiveArtifacts) == 0 {
				effectiveArtifacts = spec.Artifacts
			}
			effectivePullDest := orDefault(pullDest, spec.PullDest)
			res, err := executeOffloadRun(cmd, daemon, commandRunner, offloadRunParams{
				workload:      workload,
				command:       effCmd,
				spec:          spec,
				mode:          checkedMode,
				instance:      strings.TrimSpace(instance),
				strategy:      effectiveStrategy,
				repoDir:       effectiveRepoDir,
				artifacts:     effectiveArtifacts,
				pullDest:      effectivePullDest,
				residency:     strings.TrimSpace(residency),
				shards:        shards,
				timeoutSec:    timeoutFlag.seconds(),
				keep:          keep,
				allowPayg:     allowPayg,
				budgetPerHour: budget,
				dryRun:        dryRun,
			})
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			var ctxName string
			var unboundNonDefault bool
			if res.DryRun {
				ctxName, unboundNonDefault = activeContextNoteFor(cmd, daemon, "")
				res.Context = ctxName
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if options != nil && options.format == output.Quiet {
				return nil
			}
			if res.DryRun {
				return renderOffloadDryRun(cmd.OutOrStdout(), res, ctxName, unboundNonDefault)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&mode, "mode", "", "Routing mode: auto, local, or remote")
	cmd.Flags().StringVar(&instance, "instance", "", "Explicit provider instance override")
	if !forceOverlay {
		cmd.Flags().StringVar(&strategy, "strategy", "", "Sync strategy: sync, overlay, or none")
	}
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox")
	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Explicit path to .somewhere/workloads.yaml")
	cmd.Flags().StringSliceVar(&artifacts, "pull", nil, "Remote artifact path or glob to pull back after execution (repeatable)")
	cmd.Flags().StringVar(&pullDest, "dest", "", "Local destination directory for pulled artifacts (default: ./dist)")
	cmd.Flags().IntVar(&shards, "shards", 0, "Parallel shard count")
	cmd.Flags().StringVar(&residency, "residency", "", "Required data-residency zone (for example eu, local, us)")
	cmd.Flags().Var(timeoutFlag, "timeout", "Command timeout in seconds or a Go duration (e.g. 15m; default: 900)")
	cmd.Flags().BoolVar(&keep, "keep", false, "Keep ephemeral sandbox running after exit")
	cmd.Flags().BoolVar(&allowPayg, "allow-payg", false, "Approve pay-as-you-go cloud spend")
	cmd.Flags().Float64Var(&budgetPerHour, "budget-per-hour", 0, "Maximum hourly spend in provider currency")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print the planned offload execution without running commands or creating machines")
	return cmd
}

type offloadRunParams struct {
	workload      string
	command       []string
	spec          workloadSpec
	mode          string
	instance      string
	strategy      string
	repoDir       string
	artifacts     []string
	pullDest      string
	residency     string
	shards        int
	timeoutSec    int
	keep          bool
	allowPayg     bool
	budgetPerHour *float64
	dryRun        bool
}

func executeOffloadRun(cmd *cobra.Command, daemon daemonPaths, r runner.Runner, p offloadRunParams) (offloadRunResult, error) {
	req := buildAdviseRequest(cmd.Context(), r, p.workload, p.command, p.spec, p.mode, p.instance, p.strategy, p.residency, p.shards, p.allowPayg, p.budgetPerHour)
	if p.dryRun {
		advice, err := callComputeAdvise(cmd, daemon, req)
		if err != nil {
			return offloadRunResult{}, err
		}
		inst := advice.Instance
		if inst == "" {
			inst = p.instance
		}
		target := inst + "/offload-ephemeral"
		switch {
		case advice.Decision == "reuse_bound" && req.BoundTarget != "":
			target = req.BoundTarget
		case advice.Decision == "local":
			target = inst
			if target == "" {
				target = "local"
			}
		case inst == "":
			target = ""
		}
		return offloadRunResult{
			Action:       "run",
			Decision:     advice.Decision,
			Strategy:     p.strategy,
			Workload:     p.workload,
			Instance:     inst,
			Target:       target,
			BillingModel: advice.BillingModel,
			Reason:       advice.Reason,
			DryRun:       true,
		}, nil
	}

	submitRun := func(allowPayg bool) (offloadRunResult, error) {
		args := map[string]any{
			"command": p.command,
			"keep":    p.keep,
		}
		if p.workload != "" {
			args["workload"] = p.workload
		}
		if p.instance != "" {
			args["instance"] = p.instance
		}
		if p.mode != "" {
			args["mode"] = p.mode
		}
		if p.repoDir != "" {
			args["checkout_dir"] = p.repoDir
		}
		if len(p.artifacts) > 0 {
			args["artifacts"] = p.artifacts
		}
		if p.timeoutSec > 0 {
			args["timeout_seconds"] = p.timeoutSec
		}
		if p.spec.MemoryMiB > 0 {
			args["memory_mib"] = p.spec.MemoryMiB
		}
		if len(p.spec.Tags) > 0 {
			args["tags"] = p.spec.Tags
		}
		if req.Shards > 0 {
			args["shards"] = req.Shards
		}
		if p.spec.LeaseMinutes > 0 {
			args["lease_minutes"] = p.spec.LeaseMinutes
		}
		if allowPayg {
			args["allow_payg"] = true
		}
		if p.budgetPerHour != nil {
			args["budget_per_hour"] = *p.budgetPerHour
		}
		if req.Residency != "" {
			args["residency"] = req.Residency
		}
		if req.BoundTarget != "" {
			args["machine"] = req.BoundTarget
		}
		access, err := daemon.open(cmd)
		if err != nil {
			return offloadRunResult{}, err
		}
		key, err := newIntentKey()
		if err != nil {
			return offloadRunResult{}, err
		}
		op, _, authority, err := access.submitRoot(cmd.Context(), capability.OffloadRunV1, key, false, args)
		if err != nil {
			return offloadRunResult{}, refusedAt(err)
		}
		settled, err := followWrite(cmd, access, op, authority, nil)
		if err != nil {
			return offloadRunResult{}, refusedAt(err)
		}
		settled, _ = access.client.hydrateOperation(cmd.Context(), settled, "decision")
		var out offloadRunResult
		if err := settledFlatResult(cmd.Context(), access.client, settled, &out); err != nil {
			return offloadRunResult{}, err
		}
		if out.Decision != "local" {
			dest := orDefault(p.pullDest, "./dist")
			if len(p.artifacts) > 0 {
				if err := os.MkdirAll(dest, 0o755); err != nil {
					return offloadRunResult{}, clierror.New("SW_RUN_ARTIFACT_MISSING", "cannot create artifact destination directory").WithCause(err)
				}
			}
			_, digestOnly, err := verifyRunArtifactsWithFetcher(cmd.Context(), settled, p.artifacts, dest, false, true, access.client.openOffloadArtifact)
			if err != nil {
				return offloadRunResult{}, err
			}
			for _, rel := range digestOnly {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "note: artifact %s verified remotely (digest only; not pulled into %s)\n", rel, dest)
			}
		}
		out.Strategy = p.strategy
		out.Destroyed = out.Released && !p.keep
		return out, nil
	}

	// offload.run.v1 allocates and tears down ephemeral remote sandboxes inside swd
	// without a client upload phase, so executing a command inside an unbound local
	// Git checkout with strategy=sync (or overlay) would run in an empty sandbox.
	// Detect that case before submitting offload.run.v1 and fail fast with
	// SW_OFFLOAD_SYNC_REQUIRED pointing to `sw dev up/run/down` (or `--strategy none`).
	repoRoot, inGitRepo := "", false
	needsLocalSyncCheck := len(p.command) > 0 && req.BoundTarget == "" && p.strategy != strategyNone && p.mode != "local"
	if needsLocalSyncCheck {
		repoRoot, inGitRepo = detectLocalGitRepo(cmd.Context(), r)
	}

	allowPayg := p.allowPayg
	if !allowPayg {
		advice, err := callComputeAdvise(cmd, daemon, req)
		if err != nil {
			return offloadRunResult{}, err
		}
		if advice.Decision == "ask_approval" || advice.NeedsApproval {
			approved, promptErr := promptOffloadApproval(cmd, advice.Instance, advice.BillingModel, advice.EstimatedCostUSD)
			if promptErr != nil || !approved {
				return offloadRunResult{}, clierror.New("SW_OFFLOAD_APPROVAL_REQUIRED", fmt.Sprintf("pay-as-you-go offload to %s requires approval", advice.Instance))
			}
			allowPayg = true
		}
		if inGitRepo && (advice.Decision == "remote" || advice.Decision == "ask_approval") {
			inst := orDefault(p.instance, advice.Instance)
			return offloadRunResult{}, errOffloadSyncRequired(inst, repoRoot, p.strategy, p.command)
		}
	} else if inGitRepo {
		if p.mode == "remote" || p.instance != "" {
			inst := p.instance
			if inst == "" {
				if advice, err := callComputeAdvise(cmd, daemon, req); err == nil {
					inst = advice.Instance
				}
			}
			return offloadRunResult{}, errOffloadSyncRequired(inst, repoRoot, p.strategy, p.command)
		}
		advice, err := callComputeAdvise(cmd, daemon, req)
		if err != nil {
			return offloadRunResult{}, err
		}
		if advice.Decision == "remote" || advice.Decision == "ask_approval" {
			inst := orDefault(p.instance, advice.Instance)
			return offloadRunResult{}, errOffloadSyncRequired(inst, repoRoot, p.strategy, p.command)
		}
	}

	res, err := submitRun(allowPayg)
	if err != nil {
		return res, err
	}
	if res.Decision == "local" && len(p.command) > 0 {
		runRes, runErr := r.Run(cmd.Context(), runner.Command{
			Name:        p.command[0],
			Args:        p.command[1:],
			Stdin:       cmd.InOrStdin(),
			Stdout:      cmd.OutOrStdout(),
			Stderr:      cmd.ErrOrStderr(),
			Interactive: true,
		})
		if runErr != nil {
			cliErr := clierror.New("SW_OFFLOAD_LOCAL_FAILED", "local workload execution failed").WithCause(runErr)
			if runRes.ExitCode > 0 {
				cliErr = cliErr.WithExitCode(runRes.ExitCode)
			}
			return res, cliErr
		}
	}
	return res, nil
}

func detectLocalGitRepo(ctx context.Context, r runner.Runner) (string, bool) {
	if r == nil {
		r = runner.ExecRunner{}
	}
	res, err := r.Run(ctx, runner.Command{Name: "git", Args: []string{"rev-parse", "--show-toplevel"}})
	if err != nil {
		return "", false
	}
	root := strings.TrimSpace(string(res.Stdout))
	return root, root != ""
}

func shellArgForHint(value string) string {
	if value == "" {
		return "''"
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		safe := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == '/' || c == ':' || c == '=' || c == '+'
		if !safe {
			return shellQuote(value)
		}
	}
	return value
}

func formatShellArgsForHint(argv []string) string {
	parts := make([]string, len(argv))
	for i, arg := range argv {
		parts[i] = shellArgForHint(arg)
	}
	return strings.Join(parts, " ")
}

func errOffloadSyncRequired(instance, repoRoot, strategy string, command []string) error {
	inst := strings.TrimSpace(instance)
	targetDesc := "an ephemeral remote sandbox"
	if inst != "" {
		targetDesc = fmt.Sprintf("an ephemeral %s sandbox", inst)
	}
	cmdText := formatShellArgsForHint(command)
	var devCmd string
	if inst != "" {
		devCmd = fmt.Sprintf("sw dev up --provider %s && sw dev run -- %s && sw dev down", shellArgForHint(inst), cmdText)
	} else {
		devCmd = fmt.Sprintf("sw dev up && sw dev run -- %s && sw dev down", cmdText)
	}
	return clierror.New(
		"SW_OFFLOAD_SYNC_REQUIRED",
		fmt.Sprintf("%s does not upload local repository files from %s into %s (planned strategy=%s)", capability.OffloadRunV1, repoRoot, targetDesc, strategy),
	).WithHint(
		fmt.Sprintf("Sync and run in a remote dev sandbox instead: `%s` (or pass `--strategy none` if the command needs no local files).", devCmd),
	).WithSuggestions(devCmd)
}

func renderOffloadDryRun(w io.Writer, res offloadRunResult, ctxName string, unboundNonDefault bool) error {
	ctxLabel := strings.TrimSpace(ctxName)
	if ctxLabel == "" {
		ctxLabel = "default"
	}
	suffix := ""
	if res.Decision == "ask_approval" {
		suffix = " (re-run with --allow-payg to approve)"
	}
	if _, err := fmt.Fprintf(
		w,
		"action=%s decision=%s strategy=%s instance=%s target=%s context=%s reason=%s%s\n",
		res.Action,
		res.Decision,
		res.Strategy,
		res.Instance,
		res.Target,
		ctxLabel,
		res.Reason,
		suffix,
	); err != nil {
		return err
	}
	if res.Decision == "remote" && res.Strategy != strategyNone && strings.HasSuffix(res.Target, "/offload-ephemeral") {
		providerFlag := ""
		if strings.TrimSpace(res.Instance) != "" {
			providerFlag = " --provider " + shellArgForHint(res.Instance)
		}
		if _, err := fmt.Fprintf(
			w,
			"note: ephemeral %s does not upload local files; for local checkouts use 'sw dev up%s && sw dev run -- <cmd> && sw dev down' (or pass --strategy none)\n",
			capability.OffloadRunV1,
			providerFlag,
		); err != nil {
			return err
		}
	}
	if unboundNonDefault {
		_, err := fmt.Fprintf(
			w,
			"warning: non-default context %q active in unbound repo; switch with 'sw context use default' if unintended\n",
			ctxLabel,
		)
		return err
	}
	return nil
}
