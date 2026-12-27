package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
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
	devStateFileName        = "sw-remote-dev.env"
	devHashManifestFileName = "sw-remote-dev-hashes.json"
	devHashManifestVersion  = 1
	devSyncedKindFile       = "file"
	devSyncedKindSymlink    = "symlink"
	devSyncedKindDeleted    = "deleted"
	devSyncedKindUnknown    = "unknown"
	devDeleteBatchMaxArgs   = 200
	devDeleteBatchMaxBytes  = 16 * 1024
	devDefaultRepoDir       = "~/workspace/somewhere"
	devDefaultProvider      = "boat-dev"
	devDefaultPullBase      = "main"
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
	Target          string `json:"target" yaml:"target"`
	Provider        string `json:"provider,omitempty" yaml:"provider,omitempty"`
	Name            string `json:"name,omitempty" yaml:"name,omitempty"`
	RepoDir         string `json:"repo_dir" yaml:"repo_dir"`
	MemoryMiB       int    `json:"memory_mib,omitempty" yaml:"memory_mib,omitempty"`
	ResourceProfile string `json:"resource_profile,omitempty" yaml:"resource_profile,omitempty"`
	StateFile       string `json:"state_file" yaml:"state_file"`
	DryRun          bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
}

type devSyncResult struct {
	Target    string `json:"target" yaml:"target"`
	RepoDir   string `json:"repo_dir" yaml:"repo_dir"`
	BaseSHA   string `json:"base_sha,omitempty" yaml:"base_sha,omitempty"`
	HeadSHA   string `json:"head_sha" yaml:"head_sha"`
	Files     int    `json:"files,omitempty" yaml:"files,omitempty"`
	Deleted   int    `json:"deleted,omitempty" yaml:"deleted,omitempty"`
	Skipped   int    `json:"skipped,omitempty" yaml:"skipped,omitempty"`
	Bytes     int64  `json:"bytes,omitempty" yaml:"bytes,omitempty"`
	SHA256    string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	Full      bool   `json:"full,omitempty" yaml:"full,omitempty"`
	DryRun    bool   `json:"dry_run,omitempty" yaml:"dry_run,omitempty"`
	StateFile string `json:"state_file,omitempty" yaml:"state_file,omitempty"`
}

type devSyncedFile struct {
	Kind   string `json:"kind" yaml:"kind"`
	Mode   uint32 `json:"mode,omitempty" yaml:"mode,omitempty"`
	SHA256 string `json:"sha256,omitempty" yaml:"sha256,omitempty"`
	Link   string `json:"link,omitempty" yaml:"link,omitempty"`
}

type devHashManifest struct {
	Version      int                      `json:"version" yaml:"version"`
	Target       string                   `json:"target" yaml:"target"`
	RepoDir      string                   `json:"repo_dir" yaml:"repo_dir"`
	BaseSHA      string                   `json:"base_sha,omitempty" yaml:"base_sha,omitempty"`
	ForceFull    bool                     `json:"force_full,omitempty" yaml:"force_full,omitempty"`
	Files        map[string]devSyncedFile `json:"files" yaml:"files"`
	TrackedDirty []string                 `json:"tracked_dirty,omitempty" yaml:"tracked_dirty,omitempty"`
}

type devSyncCandidates struct {
	Files       []string
	Deleted     []string
	BaseInvalid bool
}

type devSyncPlan struct {
	ToUpload      []string
	ToDelete      []string
	ToRemoveDirs  []string
	Skipped       int
	HashedEntries map[string]devSyncedFile
	ManifestValid bool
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

func devHashManifestPath(gitDir string) string {
	return filepath.Join(gitDir, devHashManifestFileName)
}

func loadDevHashManifest(path string) (devHashManifest, bool) {
	data, err := os.ReadFile(path) // #nosec G304 -- per-worktree hash manifest inside resolved gitDir
	if err != nil {
		return devHashManifest{}, false
	}
	var m devHashManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return devHashManifest{}, false
	}
	if m.Version != devHashManifestVersion || strings.TrimSpace(m.Target) == "" || strings.TrimSpace(m.RepoDir) == "" || m.Files == nil {
		return devHashManifest{}, false
	}
	return m, true
}

func saveDevHashManifest(path string, m devHashManifest) error {
	m.Version = devHashManifestVersion
	if m.Files == nil {
		m.Files = make(map[string]devSyncedFile)
	}
	if len(m.TrackedDirty) > 0 {
		dirty := slices.Clone(m.TrackedDirty)
		slices.Sort(dirty)
		m.TrackedDirty = slices.Compact(dirty)
	}
	data, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("marshal dev hash manifest: %w", err)
	}
	data = append(data, '\n')
	return atomicfile.Write(path, data, 0o600, 0o700)
}

func isPathMissingErr(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
}

// hasRealDirAncestors reports whether every proper ancestor directory component
// of cleanedRel exists inside root as a real directory (never a symlink or file).
func hasRealDirAncestors(root *os.Root, cleanedRel string) (bool, error) {
	for i := 0; i < len(cleanedRel); i++ {
		if cleanedRel[i] != '/' {
			continue
		}
		parentDir := cleanedRel[:i]
		info, err := root.Lstat(filepath.FromSlash(parentDir))
		if err != nil {
			if isPathMissingErr(err) {
				return false, nil
			}
			return false, fmt.Errorf("lstat ancestor %s: %w", parentDir, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return false, nil
		}
	}
	return true, nil
}

func hashDevSyncEntry(root *os.Root, rel string) (devSyncedFile, bool, error) {
	cleaned, err := edgeio.CleanRelativePath(rel)
	if err != nil {
		return devSyncedFile{}, false, err
	}
	realAncestors, err := hasRealDirAncestors(root, cleaned)
	if err != nil {
		return devSyncedFile{}, false, err
	}
	if !realAncestors {
		return devSyncedFile{}, false, nil
	}
	osRel := filepath.FromSlash(cleaned)
	info, err := root.Lstat(osRel)
	if err != nil {
		if isPathMissingErr(err) {
			return devSyncedFile{}, false, nil
		}
		return devSyncedFile{}, false, fmt.Errorf("lstat %s: %w", cleaned, err)
	}
	if info.IsDir() {
		return devSyncedFile{}, false, nil
	}
	if info.Mode()&os.ModeSymlink != 0 {
		linkTarget, readErr := root.Readlink(osRel)
		if readErr != nil {
			if isPathMissingErr(readErr) {
				return devSyncedFile{}, false, nil
			}
			return devSyncedFile{}, false, fmt.Errorf("readlink %s: %w", cleaned, readErr)
		}
		return devSyncedFile{
			Kind: devSyncedKindSymlink,
			Link: linkTarget,
		}, true, nil
	}
	if !info.Mode().IsRegular() {
		return devSyncedFile{}, false, nil
	}
	f, err := root.Open(osRel)
	if err != nil {
		if isPathMissingErr(err) {
			return devSyncedFile{}, false, nil
		}
		return devSyncedFile{}, false, fmt.Errorf("open %s: %w", cleaned, err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return devSyncedFile{}, false, fmt.Errorf("hash %s: %w", cleaned, err)
	}
	return devSyncedFile{
		Kind:   devSyncedKindFile,
		Mode:   uint32(info.Mode().Perm()),
		SHA256: hex.EncodeToString(h.Sum(nil)),
	}, true, nil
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
	cands, _ := collectSyncCandidates(ctx, r, repoRoot, baseSHA)
	return cands.Files
}

// collectSyncCandidates collects both existing candidate files and tracked paths that
// were deleted relative to baseSHA. It passes --no-renames so git mv emits both the
// old (deleted) and new (added) paths, and uses --name-status so a tracked file replaced
// by a directory is distinguished from a submodule directory. When baseSHA cannot be
// resolved by git diff (for example after a rebase or GC), it falls back to listing every
// tracked file and marks BaseInvalid so callers do not trust a base-relative manifest.
func collectSyncCandidates(ctx context.Context, r runner.Runner, repoRoot, baseSHA string) (devSyncCandidates, error) {
	if r == nil {
		r = runner.ExecRunner{}
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return devSyncCandidates{}, fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	var cands devSyncCandidates
	seenFiles := make(map[string]bool)
	seenDeleted := make(map[string]bool)
	addFile := func(p string) {
		rel, cleanErr := edgeio.CleanRelativePath(p)
		if cleanErr != nil || seenFiles[rel] {
			return
		}
		realParents, parentErr := hasRealDirAncestors(root, rel)
		if parentErr != nil || !realParents {
			return
		}
		if info, statErr := root.Lstat(filepath.FromSlash(rel)); statErr == nil && !info.IsDir() {
			seenFiles[rel] = true
			cands.Files = append(cands.Files, rel)
		}
	}
	addDeleted := func(p string) {
		rel, cleanErr := edgeio.CleanRelativePath(p)
		if cleanErr != nil || seenDeleted[rel] {
			return
		}
		seenDeleted[rel] = true
		cands.Deleted = append(cands.Deleted, rel)
	}
	addPaths := func(raw []byte) {
		for p := range strings.SplitSeq(string(raw), "\x00") {
			addFile(p)
		}
	}
	addDiffStatusPaths := func(raw []byte) {
		tokens := strings.Split(string(raw), "\x00")
		for i := 0; i+1 < len(tokens); i += 2 {
			status := tokens[i]
			p := tokens[i+1]
			if status == "" || p == "" {
				continue
			}
			if status == "D" {
				addDeleted(p)
				continue
			}
			rel, cleanErr := edgeio.CleanRelativePath(p)
			if cleanErr != nil {
				continue
			}
			realParents, parentErr := hasRealDirAncestors(root, rel)
			if parentErr == nil && !realParents {
				addDeleted(rel)
				continue
			}
			info, statErr := root.Lstat(filepath.FromSlash(rel))
			if statErr == nil {
				if !info.IsDir() && !seenFiles[rel] {
					seenFiles[rel] = true
					cands.Files = append(cands.Files, rel)
				}
				continue
			}
			if isPathMissingErr(statErr) {
				addDeleted(rel)
			}
		}
	}
	trimmedBase := strings.TrimSpace(baseSHA)
	if trimmedBase != "" {
		if out, err := r.Run(ctx, runner.Command{
			Name: "git",
			Dir:  repoRoot,
			Args: []string{"diff", "--name-status", "--no-renames", "-z", trimmedBase, "--"},
		}); err == nil {
			addDiffStatusPaths(out.Stdout)
		} else {
			cands.BaseInvalid = true
			if lsOut, lsErr := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"ls-files", "-z"}}); lsErr == nil {
				addPaths(lsOut.Stdout)
			} else {
				return devSyncCandidates{}, fmt.Errorf("git ls-files failed after base diff fallback: %w", lsErr)
			}
		}
	} else {
		out, err := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"ls-files", "-z"}})
		if err != nil {
			return devSyncCandidates{}, fmt.Errorf("git ls-files failed: %w", err)
		}
		addPaths(out.Stdout)
	}
	if out, err := r.Run(ctx, runner.Command{Name: "git", Dir: repoRoot, Args: []string{"ls-files", "-z", "--others", "--exclude-standard"}}); err == nil {
		addPaths(out.Stdout)
	} else {
		return devSyncCandidates{}, fmt.Errorf("git ls-files --others failed: %w", err)
	}
	slices.Sort(cands.Files)
	slices.Sort(cands.Deleted)
	return cands, nil
}

// collectIgnoredPaths reports which paths in candidates exist locally (as non-directory
// entries beneath real directory ancestors) and are ignored by Git. It uses exact NUL-
// delimited membership against `git ls-files -z` (tracked index entries) and
// `git ls-files -z --others --exclude-standard` (untracked non-ignored files) rather than
// `git check-ignore`, avoiding all Git pathspec glob/magic interpretation (such as
// `AGENT[S].md` or `:(glob)...`).
func collectIgnoredPaths(ctx context.Context, r runner.Runner, repoRoot string, candidates []string) (map[string]bool, error) {
	ignored := make(map[string]bool)
	if len(candidates) == 0 {
		return ignored, nil
	}
	if r == nil {
		r = runner.ExecRunner{}
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	var existing []string
	seen := make(map[string]bool, len(candidates))
	for _, raw := range candidates {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil || seen[rel] {
			continue
		}
		realParents, parentErr := hasRealDirAncestors(root, rel)
		if parentErr != nil {
			return nil, parentErr
		}
		if !realParents {
			continue
		}
		info, statErr := root.Lstat(filepath.FromSlash(rel))
		if statErr != nil {
			if isPathMissingErr(statErr) {
				continue
			}
			return nil, fmt.Errorf("lstat %s: %w", rel, statErr)
		}
		if info.IsDir() {
			continue
		}
		seen[rel] = true
		existing = append(existing, rel)
	}
	if len(existing) == 0 {
		return ignored, nil
	}

	active := make(map[string]bool)
	recordListing := func(raw []byte) {
		for p := range strings.SplitSeq(string(raw), "\x00") {
			if p == "" {
				continue
			}
			if cleaned, cleanErr := edgeio.CleanRelativePath(p); cleanErr == nil {
				active[cleaned] = true
			}
		}
	}
	trackedOut, err := r.Run(ctx, runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"ls-files", "-z"},
	})
	if err != nil {
		return nil, fmt.Errorf("git ls-files failed: %w", err)
	}
	recordListing(trackedOut.Stdout)

	othersOut, err := r.Run(ctx, runner.Command{
		Name: "git",
		Dir:  repoRoot,
		Args: []string{"ls-files", "-z", "--others", "--exclude-standard"},
	})
	if err != nil {
		return nil, fmt.Errorf("git ls-files --others failed: %w", err)
	}
	recordListing(othersOut.Stdout)

	for _, rel := range existing {
		if !active[rel] {
			ignored[rel] = true
		}
	}
	return ignored, nil
}

func collectDirtyPathsRelativeToHead(ctx context.Context, r runner.Runner, repoRoot, headSHA string) ([]string, map[string]bool, error) {
	cands, err := collectSyncCandidates(ctx, r, repoRoot, headSHA)
	if err != nil {
		return nil, nil, err
	}
	deletedSet := make(map[string]bool, len(cands.Deleted))
	dirty := make([]string, 0, len(cands.Files)+len(cands.Deleted))
	seen := make(map[string]bool, len(cands.Files)+len(cands.Deleted))
	for _, raw := range cands.Files {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil || seen[rel] {
			continue
		}
		seen[rel] = true
		dirty = append(dirty, rel)
	}
	for _, raw := range cands.Deleted {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil {
			continue
		}
		deletedSet[rel] = true
		if !seen[rel] {
			seen[rel] = true
			dirty = append(dirty, rel)
		}
	}
	slices.Sort(dirty)
	return dirty, deletedSet, nil
}

// collectConflictingRemoteDirs finds upload paths that replace a previously synced
// remote directory (any path in deletedPaths or priorFiles lies beneath upload+"/"),
// plus any priorFiles paths beneath those directories that should also be marked deleted.
func collectConflictingRemoteDirs(toUpload, deletedPaths []string, priorFiles map[string]devSyncedFile) (removeDirs, extraDeleted []string) {
	if len(toUpload) == 0 {
		return nil, nil
	}
	uploadSet := make(map[string]bool, len(toUpload))
	for _, raw := range toUpload {
		if rel, err := edgeio.CleanRelativePath(raw); err == nil {
			uploadSet[rel] = true
		}
	}
	dirSeen := make(map[string]bool)
	extraSeen := make(map[string]bool)
	checkDescendant := func(p string, recordExtra bool) {
		rel, err := edgeio.CleanRelativePath(p)
		if err != nil {
			return
		}
		for cur := rel; ; {
			idx := strings.LastIndexByte(cur, '/')
			if idx <= 0 {
				break
			}
			cur = cur[:idx]
			if uploadSet[cur] {
				if !dirSeen[cur] {
					dirSeen[cur] = true
					removeDirs = append(removeDirs, cur)
				}
				if recordExtra && !extraSeen[rel] {
					extraSeen[rel] = true
					extraDeleted = append(extraDeleted, rel)
				}
			}
		}
	}
	for _, p := range deletedPaths {
		checkDescendant(p, false)
	}
	for rel, entry := range priorFiles {
		if entry.Kind == devSyncedKindDeleted {
			continue
		}
		checkDescendant(rel, true)
	}
	slices.Sort(removeDirs)
	slices.Sort(extraDeleted)
	return removeDirs, extraDeleted
}

func buildInitialDevHashManifest(ctx context.Context, r runner.Runner, repoRoot, target, repoDir, headSHA string, files []string) (devHashManifest, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return devHashManifest{}, fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	hashed := make(map[string]devSyncedFile, len(files))
	for _, raw := range files {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil {
			return devHashManifest{}, cleanErr
		}
		entry, exists, hashErr := hashDevSyncEntry(root, rel)
		if hashErr != nil {
			return devHashManifest{}, hashErr
		}
		if exists {
			hashed[rel] = entry
		}
	}
	dirty, deletedHeadSet, err := collectDirtyPathsRelativeToHead(ctx, r, repoRoot, headSHA)
	if err != nil {
		return devHashManifest{}, err
	}
	for rel := range deletedHeadSet {
		if _, present := hashed[rel]; !present {
			hashed[rel] = devSyncedFile{Kind: devSyncedKindDeleted}
		}
	}
	return devHashManifest{
		Version:      devHashManifestVersion,
		Target:       target,
		RepoDir:      repoDir,
		BaseSHA:      headSHA,
		Files:        hashed,
		TrackedDirty: dirty,
	}, nil
}

func planDevSync(
	ctx context.Context,
	r runner.Runner,
	repoRoot, baseSHA, headSHA, target, repoDir string,
	full, persistManifest, sameBoundDest bool,
	prevManifest devHashManifest,
	manifestLoaded bool,
) (devSyncPlan, error) {
	manifestSameDest := persistManifest && manifestLoaded && prevManifest.Target == target && prevManifest.RepoDir == repoDir
	manifestValid := !full && manifestSameDest && !prevManifest.ForceFull && (!sameBoundDest || prevManifest.BaseSHA == baseSHA)

	var (
		candidates devSyncCandidates
		err        error
	)
	if manifestValid {
		effectiveBase := baseSHA
		if !sameBoundDest && strings.TrimSpace(prevManifest.BaseSHA) != "" {
			effectiveBase = prevManifest.BaseSHA
		}
		candidates, err = collectSyncCandidates(ctx, r, repoRoot, effectiveBase)
		if err != nil {
			return devSyncPlan{}, err
		}
		if candidates.BaseInvalid {
			manifestValid = false
		}
	}
	if !manifestValid {
		// Full convergence scan: covers --full, explicit non-bound destination overrides,
		// and missing/corrupt/incompatible manifests so files reverted to HEAD are restored
		// cleanly on the guest and the rebuilt manifest is authoritative.
		candidates, err = collectSyncCandidates(ctx, r, repoRoot, "")
		if err != nil {
			return devSyncPlan{}, err
		}
		mergeDeleted := func(ref string) {
			if strings.TrimSpace(ref) == "" {
				return
			}
			if refCands, refErr := collectSyncCandidates(ctx, r, repoRoot, ref); refErr == nil && !refCands.BaseInvalid {
				candidates.Deleted = append(candidates.Deleted, refCands.Deleted...)
			}
		}
		mergeDeleted(headSHA)
		if sameBoundDest && strings.TrimSpace(baseSHA) != "" && baseSHA != headSHA {
			mergeDeleted(baseSHA)
		}
		slices.Sort(candidates.Deleted)
		candidates.Deleted = slices.Compact(candidates.Deleted)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return devSyncPlan{}, fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	defer func() { _ = root.Close() }()

	plan := devSyncPlan{
		HashedEntries: make(map[string]devSyncedFile, len(candidates.Files)),
		ManifestValid: manifestValid,
	}
	inspected := make(map[string]bool, len(candidates.Files)+len(candidates.Deleted)+len(prevManifest.TrackedDirty))
	uploadSeen := make(map[string]bool)
	deleteSeen := make(map[string]bool)
	addUpload := func(rel string) {
		if !uploadSeen[rel] {
			uploadSeen[rel] = true
			plan.ToUpload = append(plan.ToUpload, rel)
		}
	}
	addDelete := func(rel string) {
		if !deleteSeen[rel] {
			deleteSeen[rel] = true
			plan.ToDelete = append(plan.ToDelete, rel)
		}
	}

	ignoredDeleted, ignoreDelErr := collectIgnoredPaths(ctx, r, repoRoot, candidates.Deleted)
	if ignoreDelErr != nil {
		return devSyncPlan{}, ignoreDelErr
	}

	inspectCandidate := func(raw string, fromTrackedDelete bool) error {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil {
			return cleanErr
		}
		if inspected[rel] {
			return nil
		}
		inspected[rel] = true
		if fromTrackedDelete && ignoredDeleted[rel] {
			// File was untracked (e.g. `git rm --cached`) and matches .gitignore while
			// still present on disk: delete the stale remote copy and never upload it.
			if manifestValid {
				if prev, ok := prevManifest.Files[rel]; ok && prev.Kind == devSyncedKindDeleted {
					return nil
				}
			}
			addDelete(rel)
			return nil
		}
		entry, exists, hashErr := hashDevSyncEntry(root, rel)
		if hashErr != nil {
			return hashErr
		}
		if exists {
			plan.HashedEntries[rel] = entry
			if manifestValid {
				if prev, ok := prevManifest.Files[rel]; ok && prev == entry {
					plan.Skipped++
					return nil
				}
			}
			addUpload(rel)
			return nil
		}
		if fromTrackedDelete {
			if manifestValid {
				if prev, ok := prevManifest.Files[rel]; ok && prev.Kind == devSyncedKindDeleted {
					return nil
				}
			}
			addDelete(rel)
			return nil
		}
		if manifestSameDest {
			if prev, ok := prevManifest.Files[rel]; ok && prev.Kind != devSyncedKindDeleted {
				addDelete(rel)
			}
		}
		return nil
	}

	for _, raw := range candidates.Files {
		if err := inspectCandidate(raw, false); err != nil {
			return devSyncPlan{}, err
		}
	}
	for _, raw := range candidates.Deleted {
		if err := inspectCandidate(raw, true); err != nil {
			return devSyncPlan{}, err
		}
	}
	if manifestSameDest {
		var extraPaths []string
		extraSeen := make(map[string]bool)
		addExtra := func(raw string) {
			rel, cleanErr := edgeio.CleanRelativePath(raw)
			if cleanErr != nil || inspected[rel] || extraSeen[rel] {
				return
			}
			extraSeen[rel] = true
			extraPaths = append(extraPaths, rel)
		}
		for _, raw := range prevManifest.TrackedDirty {
			addExtra(raw)
		}
		if !manifestValid {
			for rel, prev := range prevManifest.Files {
				if prev.Kind == devSyncedKindDeleted {
					continue
				}
				addExtra(rel)
			}
		}
		ignoredSet, ignoreErr := collectIgnoredPaths(ctx, r, repoRoot, extraPaths)
		if ignoreErr != nil {
			return devSyncPlan{}, ignoreErr
		}
		for _, rel := range extraPaths {
			inspected[rel] = true
			if ignoredSet[rel] {
				// Untracked file is now ignored by .gitignore: never re-upload, and
				// delete the stale remote copy if previously synced.
				if prev, ok := prevManifest.Files[rel]; ok && prev.Kind != devSyncedKindDeleted {
					addDelete(rel)
				}
				continue
			}
			entry, exists, hashErr := hashDevSyncEntry(root, rel)
			if hashErr != nil {
				return devSyncPlan{}, hashErr
			}
			if exists {
				if manifestValid {
					plan.HashedEntries[rel] = entry
					if prev, ok := prevManifest.Files[rel]; ok && prev == entry {
						continue
					}
					addUpload(rel)
				}
			} else if prev, ok := prevManifest.Files[rel]; ok && prev.Kind != devSyncedKindDeleted {
				addDelete(rel)
			}
		}
	}

	// Detect file<->directory type transitions so conflicting remote entries are cleared
	// before tar extraction runs.
	var priorFiles map[string]devSyncedFile
	if manifestSameDest {
		priorFiles = prevManifest.Files
	}
	removeDirs, extraDeleted := collectConflictingRemoteDirs(plan.ToUpload, plan.ToDelete, priorFiles)
	plan.ToRemoveDirs = removeDirs
	for _, rel := range extraDeleted {
		addDelete(rel)
	}
	if manifestSameDest {
		for _, rel := range plan.ToUpload {
			for cur := rel; ; {
				idx := strings.LastIndexByte(cur, '/')
				if idx <= 0 {
					break
				}
				cur = cur[:idx]
				if prev, ok := prevManifest.Files[cur]; ok && prev.Kind != devSyncedKindDeleted {
					addDelete(cur)
				}
			}
		}
	}

	slices.Sort(plan.ToUpload)
	slices.Sort(plan.ToDelete)
	slices.Sort(plan.ToRemoveDirs)
	return plan, nil
}

// buildPreMutationDevHashManifest produces an intermediate manifest persisted before
// mutating the guest: every path in ToUpload or ToDelete is marked "unknown" and added
// to TrackedDirty so a partial failure followed by a local revert/restore never skips
// re-converging that path on retry.
func buildPreMutationDevHashManifest(prev devHashManifest, plan devSyncPlan) devHashManifest {
	files := make(map[string]devSyncedFile, len(prev.Files)+len(plan.ToUpload)+len(plan.ToDelete))
	for k, v := range prev.Files {
		files[k] = v
	}
	dirty := slices.Clone(prev.TrackedDirty)
	for _, rel := range plan.ToDelete {
		files[rel] = devSyncedFile{Kind: devSyncedKindUnknown}
		dirty = append(dirty, rel)
	}
	for _, rel := range plan.ToUpload {
		files[rel] = devSyncedFile{Kind: devSyncedKindUnknown}
		dirty = append(dirty, rel)
	}
	return devHashManifest{
		Version:      devHashManifestVersion,
		Target:       prev.Target,
		RepoDir:      prev.RepoDir,
		BaseSHA:      prev.BaseSHA,
		Files:        files,
		TrackedDirty: dirty,
	}
}

// buildPreMutationFullDevHashManifest records pending deletions and uploads before a
// --full or fallback sync mutates the guest, setting ForceFull so any interrupted sync
// still converges the full worktree on retry without losing untracked deletions.
func buildPreMutationFullDevHashManifest(
	target, repoDir, baseSHA string,
	prev devHashManifest,
	manifestSameDest bool,
	plan devSyncPlan,
) devHashManifest {
	files := make(map[string]devSyncedFile, len(plan.ToUpload)+len(plan.ToDelete))
	var dirty []string
	if manifestSameDest {
		for k, v := range prev.Files {
			files[k] = v
		}
		dirty = slices.Clone(prev.TrackedDirty)
	}
	for _, rel := range plan.ToDelete {
		files[rel] = devSyncedFile{Kind: devSyncedKindUnknown}
		dirty = append(dirty, rel)
	}
	for _, rel := range plan.ToUpload {
		files[rel] = devSyncedFile{Kind: devSyncedKindUnknown}
		dirty = append(dirty, rel)
	}
	return devHashManifest{
		Version:      devHashManifestVersion,
		Target:       target,
		RepoDir:      repoDir,
		BaseSHA:      baseSHA,
		ForceFull:    true,
		Files:        files,
		TrackedDirty: dirty,
	}
}

// markCompletedDevSyncDeletions updates non-uploaded deleted paths from "unknown" to
// "deleted" after deleteRemoteFilesOverDaemon succeeds and before syncFilesOverDaemon
// starts. If upload later fails and the user restores a deleted file, "deleted" != "file"
// still triggers re-upload; if the user leaves it deleted, retry skips the redundant rm.
func markCompletedDevSyncDeletions(inflight devHashManifest, plan devSyncPlan) devHashManifest {
	uploadSet := make(map[string]bool, len(plan.ToUpload))
	for _, rel := range plan.ToUpload {
		uploadSet[rel] = true
	}
	files := make(map[string]devSyncedFile, len(inflight.Files))
	for k, v := range inflight.Files {
		files[k] = v
	}
	for _, rel := range plan.ToDelete {
		if !uploadSet[rel] {
			files[rel] = devSyncedFile{Kind: devSyncedKindDeleted}
		}
	}
	return devHashManifest{
		Version:      devHashManifestVersion,
		Target:       inflight.Target,
		RepoDir:      inflight.RepoDir,
		BaseSHA:      inflight.BaseSHA,
		ForceFull:    inflight.ForceFull,
		Files:        files,
		TrackedDirty: slices.Clone(inflight.TrackedDirty),
	}
}

func buildNextDevHashManifest(
	ctx context.Context,
	r runner.Runner,
	repoRoot, target, repoDir, headSHA string,
	prevManifest devHashManifest,
	plan devSyncPlan,
) (devHashManifest, error) {
	nextDirty, nextDeletedHeadSet, err := collectDirtyPathsRelativeToHead(ctx, r, repoRoot, headSHA)
	if err != nil {
		return devHashManifest{}, err
	}
	var nextFiles map[string]devSyncedFile
	if plan.ManifestValid && prevManifest.Files != nil {
		nextFiles = make(map[string]devSyncedFile, len(prevManifest.Files)+len(plan.HashedEntries))
		for k, v := range prevManifest.Files {
			nextFiles[k] = v
		}
	} else {
		nextFiles = make(map[string]devSyncedFile, len(plan.HashedEntries))
	}
	for rel, entry := range plan.HashedEntries {
		nextFiles[rel] = entry
	}
	for _, rel := range plan.ToDelete {
		if nextDeletedHeadSet[rel] {
			nextFiles[rel] = devSyncedFile{Kind: devSyncedKindDeleted}
		} else {
			delete(nextFiles, rel)
		}
	}
	for rel := range nextDeletedHeadSet {
		if _, present := nextFiles[rel]; !present {
			nextFiles[rel] = devSyncedFile{Kind: devSyncedKindDeleted}
		}
	}
	for rel, entry := range nextFiles {
		if entry.Kind == devSyncedKindDeleted && !nextDeletedHeadSet[rel] {
			delete(nextFiles, rel)
		}
	}
	return devHashManifest{
		Version:      devHashManifestVersion,
		Target:       target,
		RepoDir:      repoDir,
		BaseSHA:      headSHA,
		Files:        nextFiles,
		TrackedDirty: nextDirty,
	}, nil
}

// devPrepareUploadTargetsGuestScript clears remote type conflicts before tar extraction:
//   - For every ancestor prefix of an uploaded path: if it exists on the guest as a
//     regular file or symlink (never traversing into a symlink's target), unlink it.
//   - For the uploaded path itself: if it exists on the guest as a real (non-symlink)
//     directory, remove that directory so tar can extract a file or symlink in its place.
func devPrepareUploadTargetsGuestScript() string {
	return "set -e\n" +
		guestTargetPrefix(false) + "\n" +
		`case "$target" in -*) target="./$target" ;; esac
shift
[ -d "$target" ] || exit 0
for rel in "$@"; do
  [ -n "$rel" ] || continue
  cur="$target"
  rest="$rel"
  skip=0
  while :; do
    case "$rest" in
      */*)
        seg="${rest%%/*}"
        rest="${rest#*/}"
        cur="$cur/$seg"
        if [ -L "$cur" ]; then
          rm -f -- "$cur"
          skip=1
          break
        fi
        if [ -e "$cur" ] && [ ! -d "$cur" ]; then
          rm -f -- "$cur"
          skip=1
          break
        fi
        if [ ! -d "$cur" ]; then
          skip=1
          break
        fi
        ;;
      *)
        break
        ;;
    esac
  done
  [ "$skip" = 0 ] || continue
  full="$target/$rel"
  if [ -d "$full" ] && [ ! -L "$full" ]; then
    chmod -R u+w -- "$full" 2>/dev/null || :
    rm -rf -- "$full"
  fi
done
`
}

func prepareRemoteUploadTargetsOverDaemon(ctx context.Context, access daemonAccess, localHost, target, repoDir string, paths []string) error {
	return runBatchedDevGuestPathScript(ctx, access, localHost, target, repoDir, paths, devPrepareUploadTargetsGuestScript(), "sw-dev-sync-prepare")
}

func isRemoteDirConflictError(err error) bool {
	return err != nil && strings.Contains(err.Error(), "cannot replace directory")
}

func mergeSortedUnique(lists ...[]string) []string {
	var total int
	for _, l := range lists {
		total += len(l)
	}
	if total == 0 {
		return nil
	}
	out := make([]string, 0, total)
	for _, l := range lists {
		out = append(out, l...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// devDeleteGuestScript removes synced files that were deleted locally without
// following intermediate symlinks or removing directories. Every path arrives
// as a positional argument ($1 = guestDir, $2.. = validated relative paths).
func devDeleteGuestScript() string {
	return "set -e\n" +
		guestTargetPrefix(false) + "\n" +
		`case "$target" in -*) target="./$target" ;; esac
shift
[ -d "$target" ] || exit 0
for rel in "$@"; do
  [ -n "$rel" ] || continue
  cur="$target"
  rest="$rel"
  skip=0
  while :; do
    case "$rest" in
      */*)
        seg="${rest%%/*}"
        rest="${rest#*/}"
        cur="$cur/$seg"
        if [ -L "$cur" ]; then
          skip=1
          break
        fi
        ;;
      *)
        break
        ;;
    esac
  done
  [ "$skip" = 0 ] || continue
  full="$target/$rel"
  if [ -L "$full" ] || { [ -e "$full" ] && [ ! -d "$full" ]; }; then
    rm -f -- "$full"
    parent="${rel%/*}"
    while [ "$parent" != "$rel" ] && [ -n "$parent" ]; do
      rmdir -- "$target/$parent" 2>/dev/null || break
      next="${parent%/*}"
      if [ "$next" = "$parent" ]; then break; fi
      parent="$next"
    done
  fi
done
`
}

func deleteRemoteFilesOverDaemon(ctx context.Context, access daemonAccess, localHost, target, repoDir string, files []string) error {
	return runBatchedDevGuestPathScript(ctx, access, localHost, target, repoDir, files, devDeleteGuestScript(), "sw-dev-sync-delete")
}

func runBatchedDevGuestPathScript(ctx context.Context, access daemonAccess, localHost, target, repoDir string, paths []string, script, arg0 string) error {
	if len(paths) == 0 {
		return nil
	}
	guestDir, err := normalizeFSSyncGuestDir(repoDir)
	if err != nil {
		return err
	}
	cleaned := make([]string, 0, len(paths))
	for _, raw := range paths {
		rel, cleanErr := edgeio.CleanRelativePath(raw)
		if cleanErr != nil || !validFSSyncRel(rel) {
			return clierror.New("SW_DEV_SYNC_FAILED", fmt.Sprintf("unsafe relative delete path %q", raw))
		}
		cleaned = append(cleaned, rel)
	}
	slices.Sort(cleaned)
	cleaned = slices.Compact(cleaned)

	for len(cleaned) > 0 {
		batchLen := 0
		batchBytes := 0
		for batchLen < len(cleaned) && batchLen < devDeleteBatchMaxArgs {
			nextBytes := batchBytes + len(cleaned[batchLen]) + 1
			if batchLen > 0 && nextBytes > devDeleteBatchMaxBytes {
				break
			}
			batchBytes = nextBytes
			batchLen++
		}
		batch := cleaned[:batchLen]
		cleaned = cleaned[batchLen:]

		argv := make([]string, 0, 5+len(batch))
		argv = append(argv, "sh", "-c", script, arg0, guestDir)
		argv = append(argv, batch...)
		res, execErr := runDaemonExec(ctx, access, daemonExecRequest{
			Machine:        target,
			LocalHost:      localHost,
			Argv:           argv,
			TimeoutSeconds: defaultMachineCPTimeoutSeconds,
		})
		if execErr != nil {
			return execErr
		}
		if res.Status != 0 {
			msg := strings.TrimSpace(res.Stderr)
			if msg == "" {
				msg = fmt.Sprintf("remote delete exited with status %d", res.Status)
			}
			return clierror.New("SW_DEV_SYNC_FAILED", "remote sync delete failed: "+msg).WithExitCode(res.Status)
		}
	}
	return nil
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
