package cli

import (
	"fmt"
	"io"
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
		preservePaths, artifacts                                             []string
		shards, timeoutSec                                                   int
		keep, allowPayg, dryRun                                              bool
		budgetPerHour                                                        float64
	)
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
			effectiveStrategy := strings.TrimSpace(strategy)
			if forceOverlay {
				effectiveStrategy = strategyOverlay
			} else if effectiveStrategy == "" {
				effectiveStrategy = orDefault(spec.Strategy, strategySync)
			}
			effCmd := command
			if len(effCmd) == 0 && strings.TrimSpace(spec.Command) != "" {
				effCmd = []string{"sh", "-c", spec.Command}
			}
			res, err := executeOffloadRun(cmd, daemon, commandRunner, offloadRunParams{
				workload:      workload,
				command:       effCmd,
				spec:          spec,
				mode:          checkedMode,
				instance:      strings.TrimSpace(instance),
				strategy:      effectiveStrategy,
				residency:     strings.TrimSpace(residency),
				shards:        shards,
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
		cmd.Flags().StringVar(&strategy, "strategy", "", "Sync strategy: sync or overlay")
	}
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox")
	cmd.Flags().StringVar(&manifestPath, "manifest", "", "Explicit path to .somewhere/workloads.yaml")
	cmd.Flags().StringSliceVar(&preservePaths, "preserve", nil, "Relative paths to preserve across syncs (repeatable)")
	cmd.Flags().StringSliceVar(&artifacts, "pull", nil, "Remote artifact path or glob to pull back after execution (repeatable)")
	cmd.Flags().StringVar(&pullDest, "dest", "", "Local destination directory for pulled artifacts (default: ./dist)")
	cmd.Flags().IntVar(&shards, "shards", 0, "Parallel shard count")
	cmd.Flags().StringVar(&residency, "residency", "", "Required data-residency zone (for example eu, local, us)")
	cmd.Flags().IntVar(&timeoutSec, "timeout", 0, "Command timeout in seconds (default: 900)")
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
	residency     string
	shards        int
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
		if advice.Decision == "ask_approval" && !p.allowPayg {
			approved, promptErr := promptOffloadApproval(cmd, advice.Instance, advice.BillingModel, advice.EstimatedCostUSD)
			if promptErr != nil || !approved {
				return offloadRunResult{}, clierror.New("SW_OFFLOAD_APPROVAL_REQUIRED", fmt.Sprintf("pay-as-you-go offload to %s requires approval", advice.Instance))
			}
			advice.Decision = "remote"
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
		var out offloadRunResult
		if err := settledFlatResult(settled, &out); err != nil {
			return offloadRunResult{}, err
		}
		out.Strategy = p.strategy
		out.Destroyed = out.Released && !p.keep
		return out, nil
	}

	res, err := submitRun(p.allowPayg)
	if err != nil {
		return res, err
	}
	if res.Decision == "ask_approval" && !p.allowPayg {
		approved, promptErr := promptOffloadApproval(cmd, res.Instance, res.BillingModel, nil)
		if promptErr != nil || !approved {
			return offloadRunResult{}, clierror.New("SW_OFFLOAD_APPROVAL_REQUIRED", fmt.Sprintf("pay-as-you-go offload to %s requires approval", res.Instance))
		}
		res, err = submitRun(true)
		if err != nil {
			return res, err
		}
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

func renderOffloadDryRun(w io.Writer, res offloadRunResult, ctxName string, unboundNonDefault bool) error {
	ctxLabel := strings.TrimSpace(ctxName)
	if ctxLabel == "" {
		ctxLabel = "default"
	}
	if _, err := fmt.Fprintf(
		w,
		"action=%s decision=%s strategy=%s instance=%s target=%s context=%s reason=%s\n",
		res.Action,
		res.Decision,
		res.Strategy,
		res.Instance,
		res.Target,
		ctxLabel,
		res.Reason,
	); err != nil {
		return err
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

func newOffloadStatusCommand(options *globalOptions, commandRunner runner.Runner) *cobra.Command {
	var target, repoDir string
	cmd := &cobra.Command{
		Use:         "status",
		Short:       "Show the current worktree's bound remote offload/dev sandbox",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := readDevStatus(cmd.Context(), commandRunner, target, repoDir)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if options != nil && options.format == output.Quiet {
				return nil
			}
			if !res.Bound {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "unbound (state file: %s)\n", res.StateFile)
				return err
			}
			base := res.BaseSHA
			if base == "" {
				base = "unknown"
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "target=%s repo_dir=%s base=%s state=%s\n", res.Target, res.RepoDir, base, res.StateFile)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().StringVar(&repoDir, "repo-dir", "", "Checkout directory inside the sandbox")
	return cmd
}

func newOffloadDownCommand(options *globalOptions, daemon daemonPaths, commandRunner runner.Runner) *cobra.Command {
	var target string
	var dryRun bool
	cmd := &cobra.Command{
		Use:         "down",
		Short:       "Destroy the bound remote offload/dev sandbox and clear its local binding",
		Args:        cobra.NoArgs,
		Annotations: devCommandAnnotations(),
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := performDevDown(cmd, daemon, commandRunner, target, dryRun)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			if options != nil && structured(options.format) {
				return encodeOutput(cmd.OutOrStdout(), options.format, res)
			}
			if options != nil && options.format == output.Quiet {
				return nil
			}
			if !res.Bound {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "offload: no sandbox bound to this worktree")
				return nil
			}
			if res.DryRun {
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "action=down target=%s state=%s\n", res.Target, res.StateFile)
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "destroyed %s\n", res.Target)
			return err
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "Override the bound sandbox target")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print planned actions without calling swd")
	return cmd
}
