package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

var claimTargetPattern = regexp.MustCompile(`^([A-Z][A-Z0-9]{1,15}-[0-9]+|[0-9]{3,})$`)

type upResult struct {
	Mode       string   `json:"mode" yaml:"mode"`
	Target     string   `json:"target" yaml:"target"`
	Provider   string   `json:"provider" yaml:"provider"`
	RatePerHr  float64  `json:"rate_usd_per_hour" yaml:"rate_usd_per_hour"`
	Operation  string   `json:"operation,omitempty" yaml:"operation,omitempty"`
	CostBanner string   `json:"cost_banner" yaml:"cost_banner"`
	Services   []string `json:"services,omitempty" yaml:"services,omitempty"`
	Synced     int      `json:"synced_files,omitempty" yaml:"synced_files,omitempty"`
	URLs       []string `json:"urls,omitempty" yaml:"urls,omitempty"`
	ElapsedMs  int64    `json:"elapsed_ms,omitempty" yaml:"elapsed_ms,omitempty"`
	Pending    bool     `json:"pending,omitempty" yaml:"pending,omitempty"`
}

func newUpCommand(options *globalOptions, daemon daemonPaths, syncRunner runner.Runner) *cobra.Command {
	if syncRunner == nil {
		syncRunner = runner.ExecRunner{}
	}
	var (
		planOnly     bool
		dir          string
		providerFlag string
		key          string
		noWait       bool
	)
	cmd := &cobra.Command{
		Use:   "up [target]",
		Short: "Start a project workspace, ad-hoc local sandbox, or ticket claim target",
		Long: "Strict 3-rule dispatch:\n" +
			"  (a) Project manifest (somewhere.toml; dual manifest = hard error): compiles to sw.plan.v1 (--plan prints IR read-only), ensures/syncs workspace, and applies via plan.apply.v1.\n" +
			"  (b) Ad-hoc mode (no project file): requires a Git repository root (refusing $HOME, /, /tmp) and boots/syncs a local_free sandbox only.\n" +
			"  (c) Claim target (e.g. INT-1234): when a tickets module is active in the current Context and target does not collide with declared services/workloads, runs work.plan.v1 (--plan) or work.start.v1.",
		Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			target := ""
			if len(args) == 1 {
				target = strings.TrimSpace(args[0])
			}
			workDir := strings.TrimSpace(dir)
			if workDir == "" {
				var err error
				workDir, err = os.Getwd()
				if err != nil {
					return clierror.New("SW_UP_DIR_INVALID", "cannot determine working directory").WithCause(err)
				}
			}
			workDir, err := filepath.Abs(workDir)
			if err != nil {
				return clierror.New("SW_UP_DIR_INVALID", "cannot resolve working directory").WithCause(err)
			}
			if config.IsForbiddenProjectRoot(workDir) {
				return printRefusal(cmd, options.format, clierror.New(
					"SW_UP_GIT_REQUIRED",
					fmt.Sprintf("refusing `up` in %s; run inside a project repository directory", workDir),
				).WithHint("Change into a project repository (`cd <repo>`) or create one with `git init`."))
			}

			discovered, err := config.DiscoverProjectManifest(workDir)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			var manifest *config.ProjectManifest
			if discovered != nil && discovered.Kind == config.ProjectSourceTOML {
				loaded, loadErr := config.LoadProjectManifest(discovered.Path)
				if loadErr != nil {
					return printRefusal(cmd, options.format, loadErr)
				}
				manifest = &loaded
			}

			// Rule (c): explicit target collision check + dynamic Context tickets claim routing.
			if target != "" {
				if manifest != nil {
					if err := checkTargetManifestCollision(target, *manifest); err != nil {
						return printRefusal(cmd, options.format, err)
					}
				}
				if claimTargetPattern.MatchString(target) {
					access, openErr := daemon.openAtDir(cmd, workDir)
					if openErr == nil && daemonOffersTicketsRole(cmd.Context(), access) {
						return runUpClaimTarget(cmd, options, access, target, providerFlag, planOnly, key, noWait)
					}
				}
			}

			// Rule (a): Project manifest (TOML or .env.ts).
			if discovered != nil {
				return runUpProjectManifest(cmd, options, daemon, syncRunner, workDir, discovered, manifest, target, providerFlag, planOnly, key, noWait)
			}

			// Rule (b): Ad-hoc mode (no project file).
			return runUpAdHoc(cmd, options, daemon, syncRunner, workDir, target, planOnly, key, noWait)
		},
	}
	cmd.Flags().BoolVar(&planOnly, "plan", false, "Compile and print the execution plan read-only without executing side effects")
	cmd.Flags().StringVar(&dir, "dir", "", "Working directory (default: current directory)")
	cmd.Flags().StringVar(&providerFlag, "provider", "", "Explicit provider instance override (project manifest mode only)")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Operation")
	return cmd
}

func checkTargetManifestCollision(target string, manifest config.ProjectManifest) error {
	if _, ok := manifest.Services[target]; ok {
		return clierror.New(
			"SW_UP_TARGET_AMBIGUOUS",
			fmt.Sprintf("target %q collides with declared service [services.%s] in somewhere.toml", target, target),
		)
	}
	if _, ok := manifest.Workloads[target]; ok {
		return clierror.New(
			"SW_UP_TARGET_AMBIGUOUS",
			fmt.Sprintf("target %q collides with declared workload [workloads.%s] in somewhere.toml", target, target),
		)
	}
	return nil
}

func runUpProjectManifest(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	syncRunner runner.Runner,
	workDir string,
	discovered *config.DiscoveredProject,
	manifest *config.ProjectManifest,
	targetOverride, providerFlag string,
	planOnly bool,
	key string,
	noWait bool,
) error {
	if discovered.Kind != config.ProjectSourceTOML || manifest == nil {
		return printRefusal(cmd, options.format, clierror.New(
			"SW_CONFIG_VALIDATION_FAILED",
			fmt.Sprintf("TypeScript blueprint %s cannot be compiled directly by `up` without the blueprint evaluator", discovered.Path),
		).WithHint("Use `somewhere.toml` for declarative project startup, or run `sw env up` with the blueprint runtime."))
	}

	machineSlug := strings.TrimSpace(targetOverride)
	if machineSlug == "" {
		machineSlug = resolveProjectMachineName(discovered.Root, manifest)
	}
	services := make([]string, 0, len(manifest.Services))
	for name := range manifest.Services {
		services = append(services, name)
	}
	sort.Strings(services)

	preferredProvider := strings.TrimSpace(providerFlag)
	if preferredProvider == "" {
		preferredProvider = strings.TrimSpace(manifest.Workspace.Provider)
	}

	if planOnly {
		ctxName, unboundNonDefault := activeContextNoteFor(cmd, daemon, workDir)
		alignedManifest := alignManifestGuestPaths(*manifest, discovered.Root)
		planTarget := machineSlug
		if preferredProvider != "" && preferredProvider != "auto" && !strings.Contains(planTarget, "/") {
			planTarget = preferredProvider + "/" + planTarget
		}
		plan, err := config.CompileProjectPlan(alignedManifest, discovered.Root, planTarget, ctxName, "")
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		plan.Mode = "diff"
		planProvider := cmpOr(preferredProvider, "auto")
		var planRate float64
		if access, openErr := daemon.openAtDir(cmd, workDir); openErr == nil {
			if resolvedProv, resolvedRate, matched := resolveWorkspaceProvider(cmd.Context(), access, preferredProvider); matched && resolvedProv != "" {
				planProvider = resolvedProv
				planRate = resolvedRate
			}
		}
		return renderUpPlan(cmd, options, plan, planTarget, planProvider, planRate, ctxName, unboundNonDefault)
	}

	startedAt := time.Now()
	progress := newTTYProgress(cmd, options.format)
	defer progress.Clear()

	// Open daemon once against workDir so HTTP X-Sw-Context == access.contextName == PlanTrust.Context.
	access, err := daemon.openAtDir(cmd, workDir)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	ctxName := cmpOr(access.contextName, "default")
	alignedManifest := alignManifestGuestPaths(*manifest, discovered.Root)
	plan, err := config.CompileProjectPlan(alignedManifest, discovered.Root, machineSlug, ctxName, "")
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}

	totalSteps := 3
	if plan.Trust != nil {
		totalSteps++
	}
	step := 0

	// Step 1: Enforce [requires] trust gate BEFORE creating machines or syncing files.
	if plan.Trust != nil {
		step++
		progress.Phase(step, totalSteps, "Checking workspace trust gates")
		trustPlan := config.SwPlanV1{
			Version: config.SwPlanVersion,
			PlanID:  plan.PlanID + ":trust",
			Mode:    "apply",
			Trust:   plan.Trust,
			Steps:   []config.PlanStep{},
		}
		trustArgs, encErr := encodeStructMap(trustPlan)
		if encErr != nil {
			return printRefusal(cmd, options.format, encErr)
		}
		trustOp, trustErr := submitAndFollowUp(cmd, options, access, capability.PlanApplyV1, "", false, trustArgs)
		if trustErr != nil {
			return printRefusal(cmd, options.format, trustErr)
		}
		if trustOp.State != contract.OperationStateSucceeded {
			return printRefusal(cmd, options.format, operationFailureError(trustOp))
		}
	}

	// Step 2: Ensure the workspace machine exists and is running.
	step++
	progress.Phase(step, totalSteps, "Starting workspace machine "+machineSlug)
	ensuredMachine, providerName, rate, ensureOp, pending, err := ensureWorkspaceMachine(
		cmd, options, access, machineSlug, preferredProvider, manifest.Workspace, false, "", noWait,
	)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if pending {
		progress.Clear()
		return renderUpResult(cmd, options, upResult{
			Mode:       "project",
			Target:     ensuredMachine,
			Provider:   providerName,
			RatePerHr:  rate,
			Operation:  ensureOp,
			CostBanner: formatCostBanner(providerName, rate, cmd.Root().Name()),
			Services:   services,
			ElapsedMs:  time.Since(startedAt).Milliseconds(),
			Pending:    true,
		})
	}

	// Step 3: Sync the local project directory into the guest workspace and align
	// effective Workdir + per-service relative Cwd onto the synced checkout.
	step++
	progress.Phase(step, totalSteps, "Syncing project files to "+ensuredMachine)
	syncDir, _ := resolveGuestProjectDirs(manifest, discovered.Root)
	syncedFiles, err := syncProjectDirectoryOverDaemon(cmd.Context(), access, syncRunner, options, ensuredMachine, syncDir, discovered.Root)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if err := recordWorkspaceCheckoutClaim(cmd, options, access, ensuredMachine, syncDir, discovered.Root); err != nil {
		return printRefusal(cmd, options.format, err)
	}

	// Step 4: Apply compiled sw.plan.v1 setup + service steps targeting the ensured machine.
	opID := ensureOp
	finalPlan, err := config.CompileProjectPlan(alignedManifest, discovered.Root, ensuredMachine, ctxName, "")
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if len(finalPlan.Steps) > 0 {
		step++
		progress.Phase(step, totalSteps, "Applying setup and service plan")
		args, encErr := encodeStructMap(finalPlan)
		if encErr != nil {
			return printRefusal(cmd, options.format, encErr)
		}
		op, applyErr := submitAndFollowUp(cmd, options, access, capability.PlanApplyV1, key, noWait, args)
		if applyErr != nil {
			return printRefusal(cmd, options.format, applyErr)
		}
		opID = op.ID
	}

	urls := collectReadyURLsForMachine(cmd.Context(), access.client, ensuredMachine)
	progress.Clear()
	return renderUpResult(cmd, options, upResult{
		Mode:       "project",
		Target:     ensuredMachine,
		Provider:   providerName,
		RatePerHr:  rate,
		Operation:  opID,
		CostBanner: formatCostBanner(providerName, rate, cmd.Root().Name()),
		Services:   services,
		Synced:     syncedFiles,
		URLs:       urls,
		ElapsedMs:  time.Since(startedAt).Milliseconds(),
		Pending:    noWait,
	})
}

func runUpAdHoc(
	cmd *cobra.Command,
	options *globalOptions,
	daemon daemonPaths,
	syncRunner runner.Runner,
	workDir, targetOverride string,
	planOnly bool,
	key string,
	noWait bool,
) error {
	repoRoot, err := findSafeGitRoot(workDir)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	wsName := strings.TrimSpace(targetOverride)
	if wsName == "" {
		wsName = resolveProjectMachineName(repoRoot, nil)
	}

	access, err := daemon.openAtDir(cmd, workDir)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	chosen, err := selectLocalFreeProvider(cmd.Context(), access)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}

	if planOnly {
		ctxName, unboundNonDefault := activeContextNoteFor(cmd, daemon, workDir)
		planTarget := chosen.Instance + "/" + wsName
		plan := config.SwPlanV1{
			Version: config.SwPlanVersion,
			PlanID:  "adhoc:" + wsName,
			Mode:    "diff",
			Steps: []config.PlanStep{
				{
					ID:          "sandbox-create",
					Capability:  capability.MachineCreateV1,
					EffectClass: "idempotent_write",
					After:       []string{},
					Arguments: map[string]any{
						"machine":  planTarget,
						"instance": chosen.Instance,
					},
				},
			},
		}
		return renderUpPlan(cmd, options, plan, planTarget, chosen.Instance, 0, ctxName, unboundNonDefault)
	}

	startedAt := time.Now()
	progress := newTTYProgress(cmd, options.format)
	defer progress.Clear()

	progress.Phase(1, 2, "Starting local sandbox "+wsName)
	ensuredMachine, _, _, opID, pending, err := ensureWorkspaceMachine(
		cmd, options, access, wsName, chosen.Instance, config.ProjectWorkspace{}, true, key, noWait,
	)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if pending {
		progress.Clear()
		return renderUpResult(cmd, options, upResult{
			Mode:       "adhoc",
			Target:     ensuredMachine,
			Provider:   chosen.Instance,
			RatePerHr:  0,
			Operation:  opID,
			CostBanner: formatCostBanner(chosen.Instance, 0, cmd.Root().Name()),
			ElapsedMs:  time.Since(startedAt).Milliseconds(),
			Pending:    true,
		})
	}
	progress.Phase(2, 2, "Syncing project files to "+ensuredMachine)
	guestDir := "/workspace/" + wsName
	syncedFiles, err := syncProjectDirectoryOverDaemon(cmd.Context(), access, syncRunner, options, ensuredMachine, guestDir, repoRoot)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if err := recordWorkspaceCheckoutClaim(cmd, options, access, ensuredMachine, guestDir, repoRoot); err != nil {
		return printRefusal(cmd, options.format, err)
	}

	urls := collectReadyURLsForMachine(cmd.Context(), access.client, ensuredMachine)
	progress.Clear()
	return renderUpResult(cmd, options, upResult{
		Mode:       "adhoc",
		Target:     ensuredMachine,
		Provider:   chosen.Instance,
		RatePerHr:  0,
		Operation:  opID,
		CostBanner: formatCostBanner(chosen.Instance, 0, cmd.Root().Name()),
		Synced:     syncedFiles,
		URLs:       urls,
		ElapsedMs:  time.Since(startedAt).Milliseconds(),
	})
}

func runUpClaimTarget(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	target, providerFlag string,
	planOnly bool,
	key string,
	noWait bool,
) error {
	if planOnly {
		subject := "ws-" + strings.ToLower(strings.TrimSpace(target))
		planArgs := map[string]any{
			"subject": subject,
			"requirements": []any{
				map[string]any{
					"type":      "exec.v1",
					"arguments": map[string]any{"machine": subject},
				},
			},
		}
		if strings.TrimSpace(providerFlag) != "" {
			planArgs["allowed_instances"] = []string{strings.TrimSpace(providerFlag)}
		}
		op, err := submitAndFollowUp(cmd, options, access, capability.WorkPlanV1, key, noWait, planArgs)
		if err != nil {
			return printRefusal(cmd, options.format, err)
		}
		if options.format == output.Quiet {
			return nil
		}
		if structured(options.format) {
			return encodeOutput(cmd.OutOrStdout(), options.format, op)
		}
		if op.Result != nil {
			return encodeOutput(cmd.OutOrStdout(), output.JSON, *op.Result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Planned %s (op=%s)\n", target, op.ID)
		return err
	}

	startedAt := time.Now()
	args := map[string]any{"ticket": target}
	if strings.TrimSpace(providerFlag) != "" {
		args["on"] = strings.TrimSpace(providerFlag)
	}
	op, err := submitAndFollowUp(cmd, options, access, capability.WorkStartV1, key, noWait, args)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	providerName, rate := lookupProviderRate(cmd.Context(), access, providerFlag)
	if providerName == "" {
		providerName = cmpOr(providerFlag, "local")
	}
	return renderUpResult(cmd, options, upResult{
		Mode:       "claim",
		Target:     target,
		Provider:   providerName,
		RatePerHr:  rate,
		Operation:  op.ID,
		CostBanner: formatCostBanner(providerName, rate, cmd.Root().Name()),
		ElapsedMs:  time.Since(startedAt).Milliseconds(),
		Pending:    noWait && !terminal(op.State),
	})
}

func submitAndFollowUp(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	capName, key string,
	noWait bool,
	args map[string]any,
) (contract.Operation, error) {
	explicit := strings.TrimSpace(key) != ""
	if !explicit {
		var err error
		if key, err = newIntentKey(); err != nil {
			return contract.Operation{}, err
		}
	}
	access = access.withWriteIntent()
	op, _, authority, err := access.submitRoot(cmd.Context(), capName, key, explicit, args)
	if err != nil {
		return contract.Operation{}, refusedAt(err)
	}
	if terminal(op.State) {
		if op.State != contract.OperationStateSucceeded {
			return op, operationFailureError(op)
		}
		return op, nil
	}
	if noWait {
		return op, nil
	}
	settled, err := followWithTwoStageInterrupt(
		cmd.Context(),
		cmd,
		access.client,
		op.ID,
		authority,
		streamEntries(cmd, options.format),
		func(waitingOp contract.Operation, attempt string, interaction *contract.Interaction) error {
			if interaction == nil {
				return askInTerminal(cmd, access.client, waitingOp, attempt)
			}
			return answerInteractionInTerminal(cmd, access.client, waitingOp, attempt, interaction)
		},
	)
	if err != nil {
		return contract.Operation{}, refusedAt(err)
	}
	if settled.State != contract.OperationStateSucceeded {
		return settled, operationFailureError(settled)
	}
	return settled, nil
}

func renderUpPlan(cmd *cobra.Command, options *globalOptions, plan config.SwPlanV1, target, provider string, rate float64, ctxName string, unboundNonDefault bool) error {
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, plan)
	}
	out := cmd.OutOrStdout()
	cliName := "sw"
	if cmd != nil && cmd.Root() != nil && strings.TrimSpace(cmd.Root().Name()) != "" {
		cliName = cmd.Root().Name()
	}
	_, _ = fmt.Fprintf(out, "Plan: %s (target: %s, provider: %s, est. $%.2f/hr)\n", plan.PlanID, cmpOr(target, "-"), cmpOr(provider, "auto"), rate)
	ctxLabel := cmpOr(strings.TrimSpace(ctxName), "default")
	_, _ = fmt.Fprintf(out, "Context: %s\n", ctxLabel)
	if unboundNonDefault {
		_, _ = fmt.Fprintf(out, "Warning: non-default context %q active in unbound repo; switch with 'sw context use default' if unintended\n", ctxLabel)
	}
	if plan.Trust != nil {
		var gates []string
		if len(plan.Trust.Destinations) > 0 {
			gates = append(gates, "destinations="+strings.Join(plan.Trust.Destinations, ","))
		}
		if len(plan.Trust.Secrets) > 0 {
			gates = append(gates, "secrets="+strings.Join(plan.Trust.Secrets, ","))
		}
		if plan.Trust.VPN != nil && (plan.Trust.VPN.Enabled || plan.Trust.VPN.Profile != "") {
			if plan.Trust.VPN.Profile != "" {
				gates = append(gates, "vpn="+plan.Trust.VPN.Profile)
			} else {
				gates = append(gates, "vpn=required")
			}
		}
		if len(plan.Trust.Network) > 0 {
			gates = append(gates, "network="+strings.Join(plan.Trust.Network, ","))
		}
		if len(plan.Trust.Providers) > 0 {
			gates = append(gates, "providers="+strings.Join(plan.Trust.Providers, ","))
		}
		if len(plan.Trust.Bundles) > 0 {
			gates = append(gates, "bundles="+strings.Join(plan.Trust.Bundles, ","))
		}
		if len(gates) > 0 {
			_, _ = fmt.Fprintf(out, "Gates (context: %s): %s\n", cmpOr(plan.Trust.Context, "default"), strings.Join(gates, "  "))
		} else {
			_, _ = fmt.Fprintf(out, "Gates (context: %s): trust verification\n", cmpOr(plan.Trust.Context, "default"))
		}
	}
	if len(plan.Steps) == 0 {
		_, _ = fmt.Fprintln(out, "Steps: none")
	} else {
		table := output.NewHumanTable(out, options.noColor, "STEP", "CAPABILITY", "EFFECT", "AFTER", "DETAIL")
		for _, step := range plan.Steps {
			after := "-"
			if len(step.After) > 0 {
				after = strings.Join(step.After, ", ")
			}
			detail := summarizePlanStepDetail(step)
			table.AddRow(step.ID, step.Capability, cmpOr(step.EffectClass, "-"), after, detail)
		}
		if err := table.Render(); err != nil {
			return err
		}
	}
	_, _ = fmt.Fprintf(out, "Next: %s up | %s up --plan -o json\n", cliName, cliName)
	return nil
}

func summarizePlanStepDetail(step config.PlanStep) string {
	var parts []string
	if svc, ok := step.Arguments["service"].(string); ok && svc != "" {
		parts = append(parts, "service="+svc)
	}
	if m, ok := step.Arguments["machine"].(string); ok && m != "" {
		parts = append(parts, "machine="+m)
	}
	if cwd, ok := step.Arguments["cwd"].(string); ok && cwd != "" {
		parts = append(parts, "cwd="+cwd)
	}
	if len(parts) == 0 {
		return "-"
	}
	return strings.Join(parts, " ")
}

func collectReadyURLsForMachine(ctx context.Context, client daemonClient, machine string) []string {
	if strings.TrimSpace(machine) == "" {
		return nil
	}
	read, err := client.view(ctx, viewEndpoints)
	if err != nil {
		return nil
	}
	_, bare, hasSlash := strings.Cut(machine, "/")
	if !hasSlash {
		bare = machine
	}
	seen := map[string]bool{}
	var urls []string
	for _, raw := range read.Rows {
		var env struct {
			Current ingressServiceEndpoint `json:"current"`
		}
		var ep ingressServiceEndpoint
		if json.Unmarshal(raw, &env) == nil && env.Current.Machine != "" {
			ep = env.Current
		} else if json.Unmarshal(raw, &ep) != nil {
			continue
		}
		if ep.Machine != machine && ep.Machine != bare {
			continue
		}
		u := projectPinnedURL(ep, true)
		if u == "" {
			u = projectEndpointURL(ep, true)
		}
		if u != "" && !seen[u] {
			seen[u] = true
			urls = append(urls, u)
		}
	}
	sort.Strings(urls)
	return urls
}

func formatElapsedDuration(ms int64) string {
	if ms < 1000 {
		return fmt.Sprintf("%dms", ms)
	}
	d := time.Duration(ms) * time.Millisecond
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return d.Round(time.Second).String()
}

func renderUpResult(cmd *cobra.Command, options *globalOptions, res upResult) error {
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, res)
	}
	out := cmd.OutOrStdout()
	cliName := "sw"
	if cmd != nil && cmd.Root() != nil && strings.TrimSpace(cmd.Root().Name()) != "" {
		cliName = cmd.Root().Name()
	}
	statusWord := "Ready"
	if res.Pending {
		statusWord = "Started"
	}
	summaryParts := []string{cmpOr(res.Provider, "local"), fmt.Sprintf("$%.2f/hr", res.RatePerHr)}
	if res.Synced > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("synced %d files", res.Synced))
	}
	if res.ElapsedMs > 0 {
		summaryParts = append(summaryParts, formatElapsedDuration(res.ElapsedMs))
	}
	_, _ = fmt.Fprintf(out, "%s: %s (%s)\n", statusWord, res.Target, strings.Join(summaryParts, ", "))
	if _, err := fmt.Fprintln(out, res.CostBanner); err != nil {
		return err
	}
	if len(res.URLs) > 0 {
		_, _ = fmt.Fprintln(out, "URLs:")
		for _, u := range res.URLs {
			_, _ = fmt.Fprintf(out, "  %s\n", u)
		}
	}
	if res.Pending && res.Operation != "" {
		_, _ = fmt.Fprintf(out, "Next: %s operation follow %s | %s status\n", cliName, res.Operation, cliName)
		return nil
	}
	nextSteps := []string{
		fmt.Sprintf("%s sh %s", cliName, res.Target),
	}
	if len(res.URLs) > 0 || len(res.Services) > 0 {
		nextSteps = append(nextSteps, fmt.Sprintf("%s open", cliName))
	}
	nextSteps = append(nextSteps, fmt.Sprintf("%s status", cliName), fmt.Sprintf("%s down", cliName))
	_, _ = fmt.Fprintf(out, "Next: %s\n", strings.Join(nextSteps, " | "))
	return nil
}

func formatCostBanner(provider string, usdPerHour float64, cliName string) string {
	if strings.TrimSpace(cliName) == "" {
		cliName = "sw"
	}
	if strings.TrimSpace(provider) == "" {
		provider = "local"
	}
	return fmt.Sprintf("[%s · $%.2f/hr · stop: %s down]", provider, usdPerHour, cliName)
}

// recordWorkspaceCheckoutClaim durably records the synced guest checkout root on
// the target machine via claims.assert.v1 so `down <explicit-name> --destroy`
// always enforces cleanliness on that checkout from any working directory.
func recordWorkspaceCheckoutClaim(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	machine, syncDir, projectRoot string,
) error {
	if strings.TrimSpace(machine) == "" || strings.TrimSpace(syncDir) == "" {
		return nil
	}
	op, err := submitAndFollowUp(cmd, options, access, capability.ClaimsAssertV1, "", false, map[string]any{
		"subject": strings.TrimSpace(machine),
		"type":    workspaceCheckoutClaimType,
		"object": map[string]any{
			"kind": "value",
			"value": map[string]any{
				"root":         strings.TrimSpace(syncDir),
				"project_root": strings.TrimSpace(projectRoot),
			},
		},
	})
	if err != nil {
		return err
	}
	if op.State != contract.OperationStateSucceeded {
		return operationFailureError(op)
	}
	return nil
}
