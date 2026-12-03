package cli

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/output"
	"github.com/spf13/cobra"
)

type downResult struct {
	Target              string   `json:"target" yaml:"target"`
	Provider            string   `json:"provider" yaml:"provider"`
	Action              string   `json:"action" yaml:"action"`
	Operation           string   `json:"operation,omitempty" yaml:"operation,omitempty"`
	ResidualRatePerHour float64  `json:"residual_usd_per_hour" yaml:"residual_usd_per_hour"`
	ResidualRatePerDay  float64  `json:"residual_usd_per_day,omitempty" yaml:"residual_usd_per_day,omitempty"`
	ActiveOffloads      []string `json:"active_offloads,omitempty" yaml:"active_offloads,omitempty"`
}

func newDownCommand(options *globalOptions, daemon daemonPaths) *cobra.Command {
	var (
		destroy bool
		force   bool
		yes     bool
		dir     string
		key     string
		noWait  bool
	)
	cmd := &cobra.Command{
		Use:   "down [target]",
		Short: "Stop a running workspace (or destroy it with --destroy) and report post-stop residual cost",
		Long: "Stops workspace services and sleeps the workspace, printing the true post-stop residual hourly rate " +
			"from the provider's economics. If the provider cannot stop (ephemeral-only), exits non-zero naming " +
			"`down --destroy` and never destroys implicitly. With --destroy, requires a fresh affirmative clean " +
			"checkout observation on remote workspaces (failing closed unless --force is passed) and lists any " +
			"active billing `offload.run.v1` Operations.",
		Args: cobra.MaximumNArgs(1),
		Annotations: map[string]string{
			skipConfigAnnotation:     "true",
			optionalConfigAnnotation: "true",
			streamsAnnotation:        "true",
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			targetArg := ""
			if len(args) == 1 {
				targetArg = strings.TrimSpace(args[0])
			}
			workDir := strings.TrimSpace(dir)
			if workDir == "" {
				workDir, _ = os.Getwd()
			}
			access, err := daemon.openAtDir(cmd, workDir)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			access = access.withWriteIntent()
			row, err := resolveWorkspaceMachineRow(cmd.Context(), access, options, targetArg, dir)
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}

			providers, _ := readProviderRows(cmd.Context(), access)
			provRow, hasProv := matchProviderRow(providers, row)
			providerName := cmpOr(row.ProviderInstance, row.Fleet.Provider)
			if hasProv && provRow.Instance != "" {
				providerName = provRow.Instance
			}

			if !destroy {
				if hasProv && !providerSupportsStop(provRow) {
					return printRefusal(cmd, options.format, clierror.New(
						"SW_DOWN_STOP_UNSUPPORTED",
						fmt.Sprintf("provider %q does not support stopping workspaces; run `%s down %s --destroy` to delete it explicitly",
							providerName, cmd.Root().Name(), row.Fleet.Name),
					))
				}
				op, err := submitAndFollowUp(cmd, options, access, capability.MachineStopV1, key, noWait, map[string]any{
					"machine": row.Machine,
				})
				if err != nil {
					return printRefusal(cmd, options.format, err)
				}
				residualHr, residualDay := providerResidualRate(provRow, hasProv)
				return renderDownResult(cmd, options, downResult{
					Target:              row.Machine,
					Provider:            providerName,
					Action:              "stopped",
					Operation:           op.ID,
					ResidualRatePerHour: residualHr,
					ResidualRatePerDay:  residualDay,
				})
			}

			confirmPrompt := fmt.Sprintf("Permanently destroy workspace %s (%s)?", row.Machine, providerName)
			if force {
				confirmPrompt = fmt.Sprintf("Permanently destroy workspace %s (%s) WITH --force (skipping dirty-workspace checks)?", row.Machine, providerName)
			}
			cliName := cmpOr(cmd.Root().Name(), "sw")
			confirmHint := fmt.Sprintf("Re-run with `%s down %s --destroy --yes` to skip interactive confirmation.", cliName, row.Fleet.Name)
			// Under --non-interactive without --yes, fail closed immediately BEFORE
			// submitting workspace.git.observe.v1 or detaching any background work.
			if !yes && isNonInteractiveCmd(cmd) {
				return printRefusal(cmd, options.format, confirmDestructiveAction(cmd, options.format, false, confirmPrompt, confirmHint))
			}

			progress := newTTYProgress(cmd, options.format)
			defer progress.Clear()

			// --destroy path: enforce fail-closed cleanliness guard on ALL destroy calls unless --force.
			if !force {
				progress.Phase(1, 2, "Verifying workspace cleanliness for "+row.Machine)
				expectedRoots, rootsErr := resolveExpectedCheckoutRoots(cmd.Context(), access, dir, targetArg, row)
				if rootsErr != nil {
					progress.Clear()
					return printRefusal(cmd, options.format, dirtyWorkspaceError(row.Machine, fmt.Sprintf("cannot read active claims View (%v)", rootsErr)))
				}
				if err := verifyRemoteWorkspaceClean(cmd, options, access, row, expectedRoots); err != nil {
					progress.Clear()
					return printRefusal(cmd, options.format, err)
				}
			}

			progress.Clear()
			if err := confirmDestructiveAction(cmd, options.format, yes, confirmPrompt, confirmHint); err != nil {
				return printRefusal(cmd, options.format, err)
			}

			if force {
				progress.Phase(1, 1, "Destroying workspace "+row.Machine)
			} else {
				progress.Phase(2, 2, "Destroying workspace "+row.Machine)
			}
			activeOffloads := listActiveOffloadOperations(cmd.Context(), access)
			deleteArgs := map[string]any{"machine": row.Machine}
			if force {
				deleteArgs["force"] = true
			}
			op, err := submitAndFollowUp(cmd, options, access, capability.MachineDeleteV1, key, noWait, deleteArgs)
			progress.Clear()
			if err != nil {
				return printRefusal(cmd, options.format, err)
			}
			return renderDownResult(cmd, options, downResult{
				Target:              row.Machine,
				Provider:            providerName,
				Action:              "destroyed",
				Operation:           op.ID,
				ResidualRatePerHour: 0,
				ActiveOffloads:      activeOffloads,
			})
		},
	}
	cmd.Flags().BoolVar(&destroy, "destroy", false, "Delete the workspace instead of stopping it")
	cmd.Flags().BoolVar(&force, "force", false, "Force destruction even when a remote workspace has unsynced dirty edits")
	cmd.Flags().BoolVar(&yes, "yes", false, "Skip interactive confirmation when destroying")
	cmd.Flags().StringVar(&dir, "dir", "", "Working directory (default: current directory)")
	cmd.Flags().StringVar(&key, "key", "", "Explicit Intent key")
	cmd.Flags().BoolVar(&noWait, "no-wait", false, "Return once swd accepts the Operation")
	return cmd
}

func resolveWorkspaceMachineRow(ctx context.Context, access daemonAccess, options *globalOptions, targetArg, dir string) (viewMachine, error) {
	view, err := access.machines(ctx)
	if err != nil {
		return viewMachine{}, err
	}
	target := strings.TrimSpace(targetArg)
	if target == "" {
		target = inferProjectWorkspaceTarget(dir)
	}
	if target != "" {
		return view.resolve(target, "", localHostName(options.config))
	}
	if len(view.rows) == 1 {
		return view.rows[0], nil
	}
	return viewMachine{}, clierror.New(
		"SW_WORKSPACE_TARGET_REQUIRED",
		"specify a workspace target (or run inside a project directory with somewhere.toml)",
	)
}

func inferProjectWorkspaceTarget(dir string) string {
	workDir := strings.TrimSpace(dir)
	if workDir == "" {
		workDir, _ = os.Getwd()
	}
	if workDir == "" || config.IsForbiddenProjectRoot(workDir) {
		return ""
	}
	if discovered, err := config.DiscoverProjectManifest(workDir); err == nil && discovered != nil {
		var manifest *config.ProjectManifest
		if discovered.Kind == config.ProjectSourceTOML {
			if loaded, loadErr := config.LoadProjectManifest(discovered.Path); loadErr == nil {
				manifest = &loaded
			}
		}
		return resolveProjectMachineName(discovered.Root, manifest)
	}
	if root, err := findSafeGitRoot(workDir); err == nil && root != "" {
		return resolveProjectMachineName(root, nil)
	}
	return ""
}

func matchProviderRow(providers []contract.ProviderRow, row viewMachine) (contract.ProviderRow, bool) {
	for _, p := range providers {
		if row.ProviderInstance != "" && p.Instance == row.ProviderInstance {
			return p, true
		}
	}
	for _, p := range providers {
		if row.Fleet.Provider != "" && (p.Instance == row.Fleet.Provider || p.Kind == row.Fleet.Provider) {
			return p, true
		}
	}
	return contract.ProviderRow{}, false
}

func providerSupportsStop(row contract.ProviderRow) bool {
	if row.Constraints != nil && string(row.Constraints.Persistence) == "ephemeral" {
		return false
	}
	if len(row.Capabilities) == 0 {
		return true
	}
	return slices.Contains(row.Capabilities, contract.Capability(capability.MachineStopV1)) ||
		slices.Contains(row.Capabilities, contract.Capability("stop"))
}

func providerResidualRate(row contract.ProviderRow, found bool) (perHour, perDay float64) {
	if !found || row.Economics == nil {
		return 0, 0
	}
	if row.Economics.BillingModel == contract.ProviderEconomicsBillingModelLocalFree {
		return 0, 0
	}
	if tier := defaultPriceTier(row); tier != nil && tier.StoppedUsdPerDay != nil && *tier.StoppedUsdPerDay > 0 {
		return *tier.StoppedUsdPerDay / 24.0, *tier.StoppedUsdPerDay
	}
	return 0, 0
}

func listActiveOffloadOperations(ctx context.Context, access daemonAccess) []string {
	var resp struct {
		Operations []contract.Operation `json:"operations"`
		Rows       []contract.Operation `json:"rows"`
	}
	if _, err := access.client.do(ctx, http.MethodGet, "/v1/operations", nil, &resp); err != nil {
		return nil
	}
	ops := make([]contract.Operation, 0, len(resp.Operations)+len(resp.Rows))
	ops = append(ops, resp.Operations...)
	ops = append(ops, resp.Rows...)
	var active []string
	for _, op := range ops {
		if op.Capability != capability.OffloadRunV1 {
			continue
		}
		if !terminal(op.State) {
			active = append(active, fmt.Sprintf("%s (%s)", op.ID, op.State))
		}
	}
	return active
}

func renderDownResult(cmd *cobra.Command, options *globalOptions, res downResult) error {
	if options.format == output.Quiet {
		return nil
	}
	if structured(options.format) {
		return encodeOutput(cmd.OutOrStdout(), options.format, res)
	}
	out := cmd.OutOrStdout()
	if res.ResidualRatePerDay > 0 {
		_, _ = fmt.Fprintf(out, "%s %s (%s · post-stop residual: $%.2f/hr ($%.2f/day))\n",
			capitalizeWord(res.Action), res.Target, res.Provider, res.ResidualRatePerHour, res.ResidualRatePerDay)
	} else {
		_, _ = fmt.Fprintf(out, "%s %s (%s · post-stop residual: $%.2f/hr)\n",
			capitalizeWord(res.Action), res.Target, res.Provider, res.ResidualRatePerHour)
	}
	if len(res.ActiveOffloads) > 0 {
		_, _ = fmt.Fprintf(out, "Active billing run offloads: %s\n", strings.Join(res.ActiveOffloads, ", "))
	}
	return nil
}

func capitalizeWord(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
