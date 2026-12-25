package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/internal/edgeio"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/contract"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/spf13/cobra"
)

const (
	devStateFileName   = "sw-remote-dev.env"
	devDefaultRepoDir  = "~/workspace/somewhere"
	devDefaultProvider = "boat-dev"
	devDefaultPullBase = "main"
)

type devState struct {
	Target       string `json:"target" yaml:"target"`
	RepoDir      string `json:"repo_dir" yaml:"repo_dir"`
	BaseSHA      string `json:"base_sha,omitempty" yaml:"base_sha,omitempty"`
	WorktreePath string `json:"worktree_path,omitempty" yaml:"worktree_path,omitempty"`
}

type devStatusResult struct {
	Bound     bool   `json:"bound" yaml:"bound"`
	Target    string `json:"target,omitempty" yaml:"target,omitempty"`
	RepoDir   string `json:"repo_dir,omitempty" yaml:"repo_dir,omitempty"`
	BaseSHA   string `json:"base_sha,omitempty" yaml:"base_sha,omitempty"`
	StateFile string `json:"state_file" yaml:"state_file"`
}

type devUpResult struct {
	Target    string `json:"target" yaml:"target"`
	Provider  string `json:"provider,omitempty" yaml:"provider,omitempty"`
	Name      string `json:"name,omitempty" yaml:"name,omitempty"`
	RepoDir   string `json:"repo_dir" yaml:"repo_dir"`
	StateFile string `json:"state_file" yaml:"state_file"`
	DryRun    bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

type devSyncResult struct {
	Target    string `json:"target" yaml:"target"`
	RepoDir   string `json:"repo_dir" yaml:"repo_dir"`
	BaseSHA   string `json:"base_sha,omitempty" yaml:"base_sha,omitempty"`
	HeadSHA   string `json:"head_sha" yaml:"head_sha"`
	Files     int    `json:"files,omitempty" yaml:"files,omitempty"`
	Bytes     int64  `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	SHA256    string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	StateFile string `json:"state_file,omitempty" yaml:"state_file,omitempty"`
}

type devDownResult struct {
	Bound     bool   `json:"bound" yaml:"bound"`
	Target    string `json:"target,omitempty" yaml:"target,omitempty"`
	StateFile string `json:"state_file" yaml:"state_file"`
	DryRun    bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

type devGCEntry struct {
	Target       string `json:"target" yaml:"target"`
	WorktreePath string `json:"worktree_path,omitempty" yaml:"worktree_path,omitempty"`
	Reason       string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Error        string `json:"error,omitempty" yaml:"error,omitempty"`
}

type devGCResult struct {
	DryRun    bool         `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	Kept      []devGCEntry `json:"kept,omitempty" yaml:"kept,omitempty"`
	Orphans   []devGCEntry `json:"orphans,omitempty" yaml:"orphans,omitempty"`
	Destroyed []devGCEntry `json:"destroyed,omitempty" yaml:"destroyed,omitempty"`
	Failed    []devGCEntry `json:"failed,omitempty" yaml:"failed,omitempty"`
}

type devPullBranchResult struct {
	Target       string `json:"target" yaml:"target"`
	RepoDir      string `json:"repo_dir" yaml:"repo_dir"`
	Branch       string `json:"branch,omitempty" yaml:"branch,omitempty"`
	Base         string `json:"base" yaml:"base"`
	TipSHA       string `json:"tip_sha,omitempty" yaml:"tip_sha,omitempty"`
	Ahead        int    `json:"ahead,omitempty" yaml:"ahead,omitempty"`
	Lane         string `json:"lane,omitempty" yaml:"lane,omitempty"`
	WorktreePath string `json:"worktree_path,omitempty" yaml:"worktree_path,omitempty"`
	DryRun       bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

type devSnapshotRefreshResult struct {
	Instance         string   `json:"instance" yaml:"instance"`
	BaseInstance     string   `json:"base_instance" yaml:"base_instance"`
	TempTarget       string   `json:"temp_target" yaml:"temp_target"`
	HeadSHA          string   `json:"head_sha" yaml:"head_sha"`
	ConfigPath       string   `json:"config_path" yaml:"config_path"`
	PreviousSnapshot string   `json:"previous_snapshot,omitempty" yaml:"previous_snapshot,omitempty"`
	NewSnapshot      string   `json:"new_snapshot,omitempty" yaml:"new_snapshot,omitempty"`
	TempDestroyed    bool     `json:"temp_destroyed,omitempty" yaml:"temp_destroyed,omitempty"`
	Steps            []string `json:"steps,omitempty" yaml:"steps,omitempty"`
	DryRun           bool     `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

func resolveGitContext(ctx context.Context, r runner.Runner) (repoRoot, gitDir, headSHA string, err error) {
	if r == nil {
		r = runner.ExecRunner{}
	}
	res, err := r.Run(ctx, runner.Command{Name: "git", Args: []string{"rev-parse", "--show-toplevel", "--git-dir", "HEAD"}})
	if err != nil {
		return "", "", "", clierror.New("SW_DEV_NOT_GIT", "not inside a Git repository").WithCause(err)
	}
	lines := strings.Split(strings.TrimSpace(string(res.Stdout)), "\n")
	if len(lines) < 3 {
		return "", "", "", clierror.New("SW_DEV_NOT_GIT", "unexpected git rev-parse output")
	}
	repoRoot = strings.TrimSpace(lines[0])
	gitDir = strings.TrimSpace(lines[1])
	if !filepath.IsAbs(gitDir) {
		gitDir = filepath.Join(repoRoot, gitDir)
	}
	headSHA = strings.TrimSpace(lines[2])
	return repoRoot, gitDir, headSHA, nil
}

func devStatePath(gitDir string) string {
	return filepath.Join(gitDir, devStateFileName)
}

func loadDevState(path string) (devState, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return devState{}, false, nil
		}
		return devState{}, false, err
	}
	return parseDevStateBytes(path, data)
}

func parseDevStateBytes(path string, data []byte) (devState, bool, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return devState{}, false, nil
	}
	if trimmed[0] == '{' {
		var st devState
		if err := json.Unmarshal(trimmed, &st); err != nil {
			return devState{}, false, err
		}
		return st, strings.TrimSpace(st.Target) != "", nil
	}
	var st devState
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return devState{}, false, clierror.New("SW_DEV_STATE_INVALID", fmt.Sprintf("invalid state line in %s", path))
		}
		val = unquoteEnvStateValue(strings.TrimSpace(val))
		switch strings.TrimSpace(key) {
		case "REMOTE_DEV_TARGET":
			st.Target = val
		case "REMOTE_DEV_REPO_DIR":
			st.RepoDir = val
		case "REMOTE_DEV_BASE_SHA":
			st.BaseSHA = val
		case "WORKTREE_PATH":
			st.WorktreePath = val
		default:
			return devState{}, false, clierror.New("SW_DEV_STATE_INVALID", fmt.Sprintf("unknown state key %q in %s", key, path))
		}
	}
	return st, strings.TrimSpace(st.Target) != "", nil
}

func unquoteEnvStateValue(raw string) string {
	if len(raw) >= 2 {
		if (raw[0] == '\'' && raw[len(raw)-1] == '\'') || (raw[0] == '"' && raw[len(raw)-1] == '"') {
			return raw[1 : len(raw)-1]
		}
	}
	return raw
}

func validateDevEnvValue(key, val string) error {
	if strings.ContainsAny(val, "'$`\\\r\n") {
		return clierror.New("SW_DEV_STATE_INVALID", fmt.Sprintf("state value %s contains forbidden shell characters", key))
	}
	return nil
}

func saveDevState(path string, st devState) error {
	for _, kv := range []struct{ k, v string }{
		{"REMOTE_DEV_TARGET", st.Target},
		{"REMOTE_DEV_REPO_DIR", st.RepoDir},
		{"REMOTE_DEV_BASE_SHA", st.BaseSHA},
		{"WORKTREE_PATH", st.WorktreePath},
	} {
		if err := validateDevEnvValue(kv.k, kv.v); err != nil {
			return err
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "REMOTE_DEV_TARGET='%s'\n", st.Target)
	fmt.Fprintf(&b, "REMOTE_DEV_REPO_DIR='%s'\n", st.RepoDir)
	fmt.Fprintf(&b, "REMOTE_DEV_BASE_SHA='%s'\n", st.BaseSHA)
	fmt.Fprintf(&b, "WORKTREE_PATH='%s'\n", st.WorktreePath)
	return atomicfile.Write(path, []byte(b.String()), 0o600, 0o700)
}

var devNameSanitizer = regexp.MustCompile(`[^a-z0-9-]+`)

func defaultDevMachineName(repoRoot string) string {
	base := strings.ToLower(filepath.Base(repoRoot))
	base = devNameSanitizer.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "worktree"
	}
	if len(base) > 28 {
		base = strings.TrimRight(base[:28], "-")
	}
	return "rdev-" + base
}

func defaultDevRepoDir(repoRoot string) string {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(repoRoot)))
	base = devNameSanitizer.ReplaceAllString(base, "-")
	base = strings.Trim(base, "-")
	if base == "" {
		base = "repo"
	}
	if len(base) > 64 {
		base = strings.TrimRight(base[:64], "-")
	}
	return "~/workspace/" + base
}

// shellQuoteRemotePath quotes a remote POSIX path for sh/bash while expanding
// a leading "~" or "~/" via "$HOME" so non-root sandboxes resolve it safely.
func shellQuoteRemotePath(p string) string {
	if p == "~" {
		return `"$HOME"`
	}
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if rest == "" {
			return `"$HOME"`
		}
		return `"$HOME/"` + shellQuote(rest)
	}
	return shellQuote(p)
}

func splitTargetProvider(target string) (provider, machine string) {
	if p, m, ok := strings.Cut(strings.TrimSpace(target), "/"); ok {
		return strings.TrimSpace(p), strings.TrimSpace(m)
	}
	return "", strings.TrimSpace(target)
}

func isDevSandboxName(name string) bool {
	_, bare := splitTargetProvider(name)
	return strings.HasPrefix(bare, "rdev-") ||
		strings.HasPrefix(bare, "fdev-") ||
		strings.HasPrefix(bare, "forge-dev-snap-") ||
		strings.HasPrefix(bare, "offload-")
}

// collectSyncFiles lists the files a sync sends: every tracked file, or the ones changed since
// baseSHA, and the untracked ones Git does not ignore. It reads names NUL-separated, because
// Git quotes a name with a non-ASCII letter in its line output and the file would be skipped.
func collectSyncFiles(ctx context.Context, r runner.Runner, repoRoot, baseSHA string) []string {
	var paths []string
	seen := make(map[string]bool)
	addPaths := func(raw []byte) {
		for p := range strings.SplitSeq(string(raw), "\x00") {
			if p == "" || seen[p] {
				continue
			}
			full := filepath.Join(repoRoot, filepath.FromSlash(p))
			if info, err := os.Lstat(full); err == nil && !info.IsDir() {
				seen[p] = true
				paths = append(paths, p)
			}
		}
	}
	if strings.TrimSpace(baseSHA) != "" {
		if out, err := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"diff", "--name-only", "-z", baseSHA}}); err == nil {
			addPaths(out.Stdout)
		}
	} else {
		if out, err := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"ls-files", "-z"}}); err == nil {
			addPaths(out.Stdout)
		}
	}
	if out, err := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"ls-files", "-z", "--others", "--exclude-standard"}}); err == nil {
		addPaths(out.Stdout)
	}
	return paths
}

func syncFilesOverDaemon(ctx context.Context, access daemonAccess, localHost, target, repoDir, repoRoot string, files []string) (edgeio.ArchiveSummary, error) {
	if len(files) == 0 {
		return edgeio.ArchiveSummary{}, nil
	}
	var archive bytes.Buffer
	summary, err := edgeio.PackFiles(&archive, repoRoot, files)
	if err != nil {
		return edgeio.ArchiveSummary{}, err
	}
	// The archive holds every tracked file on the first sync, and swd takes at most 8 MiB in one
	// request, so a large one goes in verified chunks. A small one is still a single guest call.
	guestDir, err := normalizeFSSyncGuestDir(repoDir)
	if err != nil {
		return summary, err
	}
	if _, err := sendFSSyncArchive(ctx, access, fsSyncSend{
		Machine:        target,
		LocalHost:      localHost,
		GuestDir:       guestDir,
		Archive:        archive.Bytes(),
		SHA256:         summary.SHA256,
		TimeoutSeconds: defaultMachineCPTimeoutSeconds,
	}); err != nil {
		var typed *clierror.Error
		if errors.As(err, &typed) && strings.HasPrefix(typed.Code, "SW_FS_SYNC_") {
			return summary, clierror.New("SW_DEV_SYNC_FAILED", "remote sync failed: "+typed.Message).WithExitCode(typed.Status).WithCause(err)
		}
		return summary, err
	}
	return summary, nil
}

func isStartableProviderRow(row contract.ProviderRow) bool {
	if strings.TrimSpace(row.Instance) == "" {
		return false
	}
	if row.CatalogOnly != nil && *row.CatalogOnly {
		return false
	}
	if row.Health != contract.ProviderRowHealthOk {
		return false
	}
	if row.Economics != nil && row.Economics.Quotas != nil && row.Economics.Quotas.CanStart != nil && !*row.Economics.Quotas.CanStart {
		return false
	}
	return true
}

func isIncludedPoolExhausted(row contract.ProviderRow) bool {
	if row.Economics == nil || row.Economics.Allowance == nil {
		return false
	}
	a := row.Economics.Allowance
	return a.IncludedTotalUsd != nil && *a.IncludedTotalUsd > 0 && a.IncludedRemainingUsd != nil && *a.IncludedRemainingUsd <= 0
}

// selectDevDefaultProvider prefers devDefaultProvider ("boat-dev") when configured and
// healthy; otherwise it falls back to the cheapest healthy included_pool instance
// (for example "boat" or "exe") so `sw dev up` works out of the box without forcing
// callers to guess instance names.
func selectDevDefaultProvider(rows []contract.ProviderRow) string {
	for _, row := range rows {
		if row.Instance == devDefaultProvider && isStartableProviderRow(row) && !isIncludedPoolExhausted(row) {
			return devDefaultProvider
		}
	}
	var candidates []contract.ProviderRow
	for _, row := range rows {
		if !isStartableProviderRow(row) {
			continue
		}
		if row.Economics == nil || row.Economics.BillingModel != contract.ProviderEconomicsBillingModelIncludedPool {
			continue
		}
		if isIncludedPoolExhausted(row) {
			continue
		}
		candidates = append(candidates, row)
	}
	if len(candidates) == 0 {
		return devDefaultProvider
	}
	sort.Slice(candidates, func(i, j int) bool {
		rateI, knownI := providerHourlyRateKnown(candidates[i])
		rateJ, knownJ := providerHourlyRateKnown(candidates[j])
		if knownI != knownJ {
			return knownI
		}
		if knownI && math.Abs(rateI-rateJ) > 1e-9 {
			return rateI < rateJ
		}
		if candidates[i].Primary != candidates[j].Primary {
			return candidates[i].Primary
		}
		return candidates[i].Instance < candidates[j].Instance
	})
	return candidates[0].Instance
}

// resolveDevDefaultProvider reads the daemon's providers View (read-only, context-scoped)
// and resolves the default provider for `sw dev up`, falling back to devDefaultProvider
// if the daemon or providers View is unavailable.
func resolveDevDefaultProvider(cmd *cobra.Command, daemon daemonPaths) string {
	ctx := context.Background()
	if cmd != nil && cmd.Context() != nil {
		ctx = cmd.Context()
	}
	access := daemonAccess{client: daemon.clientForCmd(cmd)}
	rows, err := readProviderRows(ctx, access)
	if err != nil || len(rows) == 0 {
		return devDefaultProvider
	}
	return selectDevDefaultProvider(rows)
}

var deleteArchivingRetryDelay = 5 * time.Second

const deleteArchivingMaxRetries = 18

func isArchivingDeleteRefusal(err error) bool {
	if err == nil {
		return false
	}
	return cliErrorCode(refusedAt(err)) == "SW_PROVIDER_ACTION_UNSUPPORTED" &&
		strings.Contains(strings.ToLower(err.Error()), "archiving")
}

func deleteMachineViaDaemon(cmd *cobra.Command, daemon daemonPaths, target string, generation ...int64) error {
	args := map[string]any{
		"machine": target,
		"force":   true,
	}
	if len(generation) == 1 {
		args["instance"], _ = splitTargetProvider(target)
		args["resource_generation"] = generation[0]
	}
	for attempt := 0; ; attempt++ {
		_, err := submitSimpleOperation[map[string]any](cmd, daemon, capability.MachineDeleteV1, args)
		if err == nil {
			return nil
		}
		if attempt > 0 {
			switch cliErrorCode(refusedAt(err)) {
			case "SW_RESOURCE_UNKNOWN", "SW_MACHINE_NOT_FOUND":
				return nil
			}
		}
		if attempt >= deleteArchivingMaxRetries || !isArchivingDeleteRefusal(err) {
			return err
		}
		if deleteArchivingRetryDelay > 0 {
			timer := time.NewTimer(deleteArchivingRetryDelay)
			select {
			case <-cmd.Context().Done():
				timer.Stop()
				return cmd.Context().Err()
			case <-timer.C:
			}
		}
	}
}
