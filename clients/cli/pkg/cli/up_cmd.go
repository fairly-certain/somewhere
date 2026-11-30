package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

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
		ctxName := daemon.resolveContextAtDir(cmd, workDir)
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
		return output.Encode(cmd.OutOrStdout(), output.JSON, plan)
	}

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

	// Step 1: Enforce [requires] trust gate BEFORE creating machines or syncing files.
	if plan.Trust != nil {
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
	ensuredMachine, providerName, rate, ensureOp, pending, err := ensureWorkspaceMachine(
		cmd, options, access, machineSlug, preferredProvider, manifest.Workspace, false, "", noWait,
	)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if pending {
		return renderUpResult(cmd, options, upResult{
			Mode:       "project",
			Target:     ensuredMachine,
			Provider:   providerName,
			RatePerHr:  rate,
			Operation:  ensureOp,
			CostBanner: formatCostBanner(providerName, rate, cmd.Root().Name()),
			Services:   services,
		})
	}

	// Step 3: Sync the local project directory into the guest workspace and align
	// effective Workdir + per-service relative Cwd onto the synced checkout.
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

	return renderUpResult(cmd, options, upResult{
		Mode:       "project",
		Target:     ensuredMachine,
		Provider:   providerName,
		RatePerHr:  rate,
		Operation:  opID,
		CostBanner: formatCostBanner(providerName, rate, cmd.Root().Name()),
		Services:   services,
		Synced:     syncedFiles,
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
						"machine":  chosen.Instance + "/" + wsName,
						"instance": chosen.Instance,
					},
				},
			},
		}
		return output.Encode(cmd.OutOrStdout(), output.JSON, plan)
	}

	ensuredMachine, _, _, opID, pending, err := ensureWorkspaceMachine(
		cmd, options, access, wsName, chosen.Instance, config.ProjectWorkspace{}, true, key, noWait,
	)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if pending {
		return renderUpResult(cmd, options, upResult{
			Mode:       "adhoc",
			Target:     ensuredMachine,
			Provider:   chosen.Instance,
			RatePerHr:  0,
			Operation:  opID,
			CostBanner: formatCostBanner(chosen.Instance, 0, cmd.Root().Name()),
		})
	}
	guestDir := "/workspace/" + wsName
	syncedFiles, err := syncProjectDirectoryOverDaemon(cmd.Context(), access, syncRunner, options, ensuredMachine, guestDir, repoRoot)
	if err != nil {
		return printRefusal(cmd, options.format, err)
	}
	if err := recordWorkspaceCheckoutClaim(cmd, options, access, ensuredMachine, guestDir, repoRoot); err != nil {
		return printRefusal(cmd, options.format, err)
	}

	return renderUpResult(cmd, options, upResult{
		Mode:       "adhoc",
		Target:     ensuredMachine,
		Provider:   chosen.Instance,
		RatePerHr:  0,
		Operation:  opID,
		CostBanner: formatCostBanner(chosen.Instance, 0, cmd.Root().Name()),
		Synced:     syncedFiles,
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
		if structured(options.format) {
			return output.Encode(cmd.OutOrStdout(), options.format, op)
		}
		if op.Result != nil {
			return output.Encode(cmd.OutOrStdout(), output.JSON, *op.Result)
		}
		_, err = fmt.Fprintf(cmd.OutOrStdout(), "Planned %s (op=%s)\n", target, op.ID)
		return err
	}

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
	follow := access.client.followAnsweringEntries
	if capName == capability.PlanApplyV1 {
		follow = access.client.followAnsweringPlan
	}
	settled, err := follow(
		cmd.Context(),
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

func renderUpResult(cmd *cobra.Command, options *globalOptions, res upResult) error {
	if structured(options.format) {
		return output.Encode(cmd.OutOrStdout(), options.format, res)
	}
	if options.format == output.Quiet {
		return nil
	}
	_, err := fmt.Fprintln(cmd.OutOrStdout(), res.CostBanner)
	return err
}

func formatCostBanner(provider string, usdPerHour float64, cliName string) string {
	if strings.TrimSpace(cliName) == "" {
		cliName = "forge"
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
