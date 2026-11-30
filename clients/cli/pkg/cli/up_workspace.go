package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/config"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

func daemonOffersCapability(ctx context.Context, access daemonAccess, capName string) bool {
	read, err := access.client.viewWithArgs(ctx, "registry", map[string]string{"capability": capName})
	if err != nil {
		return false
	}
	for _, raw := range read.Rows {
		entry, ok := decodeRegistryEntryRow(raw)
		if !ok || entry.Capability != capName {
			continue
		}
		if entry.Availability.Available {
			return true
		}
	}
	return false
}

func daemonOffersTicketsRole(ctx context.Context, access daemonAccess) bool {
	if daemonOffersCapability(ctx, access, capability.TicketsResolveV1) {
		return true
	}
	read, err := access.client.view(ctx, "registry")
	if err != nil {
		return false
	}
	for _, raw := range read.Rows {
		entry, ok := decodeRegistryEntryRow(raw)
		if !ok || !entry.Availability.Available {
			continue
		}
		if strings.HasPrefix(entry.Capability, "tickets.") {
			return true
		}
	}
	return false
}

func decodeRegistryEntryRow(raw json.RawMessage) (contract.CapabilityDescriptor, bool) {
	var env struct {
		Current json.RawMessage `json:"current"`
	}
	if json.Unmarshal(raw, &env) != nil {
		return contract.CapabilityDescriptor{}, false
	}
	target := raw
	if len(env.Current) > 0 && string(env.Current) != "null" {
		target = env.Current
	}
	var entry contract.CapabilityDescriptor
	if json.Unmarshal(target, &entry) != nil || entry.Capability == "" {
		return contract.CapabilityDescriptor{}, false
	}
	return entry, true
}

func ensureWorkspaceMachine(
	cmd *cobra.Command,
	options *globalOptions,
	access daemonAccess,
	machineSlug, preferredProvider string,
	ws config.ProjectWorkspace,
	requireLocalFree bool,
	key string,
	noWait bool,
) (machineRef, providerName string, rate float64, opID string, pending bool, err error) {
	ctx := cmd.Context()
	if view, viewErr := access.machines(ctx); viewErr == nil {
		if existing, resolveErr := view.resolve(machineSlug, "", localHostName(options.config)); resolveErr == nil {
			providerName = cmpOr(existing.ProviderInstance, existing.Fleet.Provider)
			providerName, rate = lookupProviderRate(ctx, access, providerName)
			if existing.Observed == "running" {
				return existing.Machine, cmpOr(providerName, "local"), rate, "", false, nil
			}
			op, startErr := submitAndFollowUp(cmd, options, access, capability.MachineStartV1, key, noWait, map[string]any{
				"machine": existing.Machine,
			})
			if startErr != nil {
				return "", "", 0, "", false, startErr
			}
			return existing.Machine, cmpOr(providerName, "local"), rate, op.ID, !terminal(op.State), nil
		}
	}

	if requireLocalFree {
		chosen, selErr := selectLocalFreeProvider(ctx, access)
		if selErr != nil {
			return "", "", 0, "", false, selErr
		}
		providerName = chosen.Instance
		rate = 0
	} else {
		providerName, rate = lookupProviderRate(ctx, access, preferredProvider)
		if providerName == "" {
			providerName = cmpOr(preferredProvider, "local")
		}
	}

	machineRef = machineSlug
	if providerName != "" && providerName != "local" && !strings.Contains(machineSlug, "/") {
		machineRef = providerName + "/" + machineSlug
	}
	// ParentShape (machine.create.v1) uses deny_unknown_fields and accepts machine,
	// instance, memory_mib, etc. (not cpu).
	createArgs := map[string]any{"machine": machineRef}
	if providerName != "" && providerName != "local" {
		createArgs["instance"] = providerName
	}
	if ws.MemoryMiB != nil && *ws.MemoryMiB > 0 {
		createArgs["memory_mib"] = *ws.MemoryMiB
	}
	op, createErr := submitAndFollowUp(cmd, options, access, capability.MachineCreateV1, key, noWait, createArgs)
	if createErr != nil {
		var refusal *clierror.Error
		if errors.As(createErr, &refusal) && refusal.Code == "SW_CAPABILITY_UNKNOWN" {
			if rows, err := readProviderRows(ctx, access); err == nil && len(rows) == 0 {
				return "", "", 0, "", false, clierror.New("SW_UP_NO_PROVIDER", "no compute provider is visible to this workspace").
					WithHint("Check `sw provider list --refresh`. For Linux Docker, configure a local instance with a digest-pinned workspace image in ~/.config/somewhere/config.toml.")
			}
		}
		return "", "", 0, "", false, createErr
	}
	return machineRef, providerName, rate, op.ID, !terminal(op.State), nil
}

func syncProjectDirectoryOverDaemon(
	ctx context.Context,
	access daemonAccess,
	r runner.Runner,
	options *globalOptions,
	target, guestDir, projectRoot string,
) (int, error) {
	files := collectProjectSyncFiles(ctx, r, projectRoot)
	if len(files) == 0 {
		return 0, nil
	}
	summary, err := syncFilesOverDaemon(ctx, access, localHostName(options.config), target, guestDir, projectRoot, files)
	if err != nil {
		return 0, err
	}
	return summary.Files, nil
}

func collectProjectSyncFiles(ctx context.Context, r runner.Runner, projectRoot string) []string {
	if r != nil {
		if _, statErr := os.Stat(filepath.Join(projectRoot, ".git")); statErr == nil {
			if files := collectSyncFiles(ctx, r, projectRoot, ""); len(files) > 0 {
				return files
			}
		}
	}
	var out []string
	_ = filepath.WalkDir(projectRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "target" || name == ".venv" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(projectRoot, p)
		if relErr != nil {
			return relErr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out
}

func findSafeGitRoot(startDir string) (string, error) {
	abs, err := filepath.Abs(startDir)
	if err != nil {
		return "", clierror.New("SW_UP_GIT_REQUIRED", "cannot resolve directory for ad-hoc up").WithCause(err)
	}
	cleanStart := filepath.Clean(abs)
	if config.IsForbiddenProjectRoot(cleanStart) {
		return "", clierror.New(
			"SW_UP_GIT_REQUIRED",
			fmt.Sprintf("refusing ad-hoc up in %s; run inside a Git repository or run `git init` first", cleanStart),
		).WithHint("Change into a project repository (`cd <repo>`) or create one with `git init`.")
	}

	dir := cleanStart
	for {
		if config.IsForbiddenProjectRoot(dir) {
			return "", clierror.New(
				"SW_UP_GIT_REQUIRED",
				fmt.Sprintf("no Git repository found above %s (refusing %s); run inside a Git repo or run `git init`", cleanStart, dir),
			).WithHint("Change into a project repository (`cd <repo>`) or initialize one with `git init`.")
		}
		if _, statErr := os.Stat(filepath.Join(dir, ".git")); statErr == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", clierror.New(
				"SW_UP_GIT_REQUIRED",
				fmt.Sprintf("%s is not inside a Git repository; ad-hoc up requires a Git repo root", cleanStart),
			).WithHint("Run `git init` or `cd <repo>`.")
		}
		dir = parent
	}
}

func readProviderRows(ctx context.Context, access daemonAccess) ([]contract.ProviderRow, error) {
	read, err := access.client.view(ctx, viewProviders)
	if err != nil {
		return nil, refusedAt(err)
	}
	rows := make([]contract.ProviderRow, 0, len(read.Rows))
	for _, raw := range read.Rows {
		var env struct {
			Current json.RawMessage `json:"current"`
		}
		if json.Unmarshal(raw, &env) != nil {
			continue
		}
		target := raw
		if len(env.Current) > 0 && string(env.Current) != "null" {
			target = env.Current
		}
		var row contract.ProviderRow
		if json.Unmarshal(target, &row) == nil && row.Instance != "" {
			rows = append(rows, row)
		}
	}
	return rows, nil
}

func selectLocalFreeProvider(ctx context.Context, access daemonAccess) (contract.ProviderRow, error) {
	rows, err := readProviderRows(ctx, access)
	if err != nil {
		return contract.ProviderRow{}, err
	}
	var candidates []contract.ProviderRow
	for _, row := range rows {
		if row.Health != contract.ProviderRowHealthOk {
			continue
		}
		if row.Economics == nil || row.Economics.BillingModel != contract.ProviderEconomicsBillingModelLocalFree {
			continue
		}
		candidates = append(candidates, row)
	}
	if len(candidates) == 0 {
		return contract.ProviderRow{}, clierror.New(
			"SW_UP_NO_LOCAL_PROVIDER",
			"ad-hoc up requires a healthy local_free provider and never spends included_pool or payg implicitly",
		).WithHint("Start Docker or Apple containerization and run `sw doctor` to verify local provider health.")
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Primary != candidates[j].Primary {
			return candidates[i].Primary
		}
		return candidates[i].Instance < candidates[j].Instance
	})
	return candidates[0], nil
}

func lookupProviderRate(ctx context.Context, access daemonAccess, preferred string) (string, float64) {
	rows, err := readProviderRows(ctx, access)
	if err != nil || len(rows) == 0 {
		return preferred, 0
	}
	if strings.TrimSpace(preferred) != "" {
		for _, row := range rows {
			if row.Instance == preferred || row.Kind == preferred {
				return row.Instance, providerHourlyRate(row)
			}
		}
	}
	for _, row := range rows {
		if row.Primary {
			return row.Instance, providerHourlyRate(row)
		}
	}
	return rows[0].Instance, providerHourlyRate(rows[0])
}

func providerHourlyRate(row contract.ProviderRow) float64 {
	if row.Economics != nil {
		if row.Economics.BillingModel == contract.ProviderEconomicsBillingModelLocalFree {
			return 0
		}
		if tier := defaultPriceTier(row); tier != nil {
			return tier.RunningUsdPerHour
		}
	}
	if row.Cost != nil {
		return row.Cost.PerHour
	}
	return 0
}
