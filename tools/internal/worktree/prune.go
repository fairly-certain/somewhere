package worktree

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

var (
	// keyPattern is a cache entry the pre-commit hook writes: its snapshot, <key>, its Cargo
	// target, <key>-cargo-target, and its owner file, <key>.owner, which holds the absolute git
	// dir that <key> is the cksum of.
	keyPattern = regexp.MustCompile(`^([0-9]+)(-cargo-target|\.owner)?$`)
	// treePattern is a folder the pre-push hook makes with mktemp for a worktree of its own.
	treePattern = regexp.MustCompile(`^tree\.[A-Za-z0-9]+$`)
)

// PruneOptions say what prune may delete.
type PruneOptions struct {
	DryRun bool
	// LegacyOlderThan, when not zero, also deletes the entries of a key with no owner file whose
	// snapshot is older than this. Such entries were written before the hook wrote owners and
	// may belong to another clone, so they are kept by default.
	LegacyOlderThan time.Duration
	// Now is the time ages are judged at.
	Now time.Time
	// TargetBudget, when not zero, is the most bytes a linked worktree's target directory may
	// hold; prune trims a target over it (boundTarget).
	TargetBudget int64
	// PrimaryTargetBudget, when not zero, is the most bytes the primary checkout's target
	// directory may hold; prune trims its debug profile when it is over, never the whole target.
	PrimaryTargetBudget int64
	// TotalTargetBudget, when not zero, is the most bytes all linked worktrees' target
	// directories may hold together; prune trims the oldest unlocked targets first.
	TotalTargetBudget int64
	// IncrementalAge, when not zero, is the age past which prune removes an incremental crate
	// folder of the primary checkout's or a linked worktree's debug profile.
	IncrementalAge time.Duration
	// GoCacheBudget, when not zero, is the most bytes the Go build cache may hold; prune runs
	// go clean -cache when it is over.
	GoCacheBudget int64
	// GoModCacheBudget, when not zero, is the most bytes the Go module cache may hold; prune
	// runs go clean -modcache when it is over.
	GoModCacheBudget int64
	// DockerVolumes removes Docker's anonymous volumes that no container uses.
	DockerVolumes bool
}

// DefaultPruneOptions are the budgets make worktree-prune uses by default, which a land
// applies after it moves main.
func DefaultPruneOptions(now time.Time) PruneOptions {
	return PruneOptions{
		Now:                 now,
		TargetBudget:        DefaultTargetBudgetGiB * int64(GiB),
		PrimaryTargetBudget: DefaultPrimaryTargetBudgetGiB * int64(GiB),
		TotalTargetBudget:   DefaultTotalTargetBudgetGiB * int64(GiB),
		IncrementalAge:      DefaultIncrementalDays * 24 * time.Hour,
		GoCacheBudget:       DefaultGoCacheBudgetGiB * int64(GiB),
		GoModCacheBudget:    DefaultGoModCacheBudgetGiB * int64(GiB),
		DockerVolumes:       true,
	}
}

// PruneResult is what prune deleted, or would delete, and what it kept and why.
type PruneResult struct {
	Removed []string
	Bytes   int64
	// LegacyKept and LegacyBytes count the entries with no owner file that prune kept, of keys
	// no live worktree of this repository has.
	LegacyKept  int
	LegacyBytes int64
	// PushTreesKept are pre-push worktrees kept because a pre-push hook is running.
	PushTreesKept []string
	// LaneBranches are lane branches that no worktree has checked out. Prune never deletes them.
	LaneBranches []string
	// Targets are the agent worktree target directories over the budget and what prune did to
	// each; Primary is the primary checkout's, when it is over its own budget.
	Targets []TargetAction
	Primary *TargetAction
	// Aged are the targets with incremental crate folders older than the age.
	Aged []AgedAction
	// GoCache is the Go build cache, measured when it has a budget.
	GoCache *GoCacheAction
	// GoModCache is the Go module cache, measured when it has a budget.
	GoModCache *GoCacheAction
	// Docker is what prune did to Docker's orphan volumes, when asked to.
	Docker *DockerAction
	// SccacheRemoved is the worktrees' Cargo configuration prune removed, or would remove,
	// because it names an sccache that is not usable, and SccacheWhy says why.
	SccacheRemoved, SccacheWhy string
}

// Prune runs git worktree prune, then deletes:
//   - the hook cache entries of a key whose owner file names a git dir that no longer exists
//     and that still hashes to the key; with LegacyOlderThan, also those of a key with no owner
//     file that no live worktree has and whose snapshot is older than that;
//   - the pre-push hook's leftover worktrees of this repository, when no pre-push hook runs.
//
// It deletes only direct children of the cache roots whose names the hooks write. With
// DryRun it deletes nothing and answers what it would delete.
func Prune(ctx context.Context, env Env, opts PruneOptions) (PruneResult, error) {
	var result PruneResult
	r, err := open(ctx, env)
	if err != nil {
		return result, err
	}
	if !opts.DryRun {
		if _, err := git(ctx, r.primary, "worktree", "prune"); err != nil {
			return result, err
		}
	}
	live, err := r.liveKeys(ctx)
	if err != nil {
		return result, err
	}
	remove := func(target string) error {
		size := diskUsage(target, nil)
		if !opts.DryRun {
			if err := os.RemoveAll(target); err != nil {
				return err
			}
		}
		result.Removed = append(result.Removed, target)
		result.Bytes += size
		return nil
	}

	children, err := os.ReadDir(env.CacheRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return result, err
	}
	byKey := map[string][]string{}
	for _, child := range children {
		if match := keyPattern.FindStringSubmatch(child.Name()); match != nil {
			byKey[match[1]] = append(byKey[match[1]], filepath.Join(env.CacheRoot, child.Name()))
		}
	}
	keys := make([]string, 0, len(byKey))
	for key := range byKey {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if live[key] {
			continue
		}
		owner, err := os.ReadFile(filepath.Join(env.CacheRoot, key+".owner")) // #nosec G304 -- the hook's own record.
		var gone bool
		switch {
		case err == nil:
			gitDir := strings.TrimSpace(string(owner))
			// Gone: the git dir no longer exists, or it is this repository's record of a worktree
			// that git worktree prune drops (the key is not live), which a dry run has not dropped.
			stale := filepath.Dir(gitDir) == filepath.Join(r.common, "worktrees")
			gone = filepath.IsAbs(gitDir) && HookKey(gitDir) == key && (!exists(gitDir) || stale)
		case opts.LegacyOlderThan > 0:
			gone = opts.Now.Sub(newest(byKey[key])) > opts.LegacyOlderThan
			if !gone {
				result.countLegacy(byKey[key])
			}
		default:
			result.countLegacy(byKey[key])
		}
		if !gone {
			continue
		}
		for _, target := range byKey[key] {
			if err := remove(target); err != nil {
				return result, err
			}
		}
	}

	entries, err := r.entries(ctx)
	if err != nil {
		return result, err
	}
	checkedOut := map[string]bool{}
	for _, e := range entries {
		if !e.prunable {
			checkedOut[e.branch] = true
		}
		if env.PushRoot == "" || filepath.Dir(e.path) != env.PushRoot || !treePattern.MatchString(filepath.Base(e.path)) || e.locked || e.prunable {
			continue
		}
		if env.PushHookRunning == nil || env.PushHookRunning(ctx) {
			result.PushTreesKept = append(result.PushTreesKept, e.path)
			continue
		}
		env.say("pre-push worktree %s at tip %s", e.path, e.head)
		size := diskUsage(e.path, nil)
		if !opts.DryRun {
			if _, err := git(ctx, r.primary, "worktree", "remove", "--force", e.path); err != nil {
				return result, err
			}
		}
		result.Removed = append(result.Removed, e.path)
		result.Bytes += size
	}
	var cutoff time.Time
	if opts.IncrementalAge > 0 {
		cutoff = opts.Now.Add(-opts.IncrementalAge)
	}
	skipTargets := map[string]bool{}
	dryFreed := map[string]int64{}
	bound := func(worktree string, budget int64, primary bool) error {
		target := filepath.Join(worktree, "target")
		aged, trim, err := boundTarget(target, cutoff, budget, primary, opts.DryRun)
		if aged != nil {
			result.Aged = append(result.Aged, *aged)
			if !aged.Locked {
				dryFreed[target] += aged.Freed
			}
		}
		switch {
		case trim == nil:
		case primary:
			result.Primary = trim
		default:
			result.Targets = append(result.Targets, *trim)
			switch trim.Action {
			case "target":
				skipTargets[target] = true
			case "incremental":
				dryFreed[target] += trim.Freed
			}
		}
		return err
	}
	if err := bound(r.primary, opts.PrimaryTargetBudget, true); err != nil {
		return result, err
	}
	var linkedTargets []string
	for _, e := range entries[1:] {
		// Every linked worktree of this repository (.claude/worktrees, T3 worktrees, cache
		// worktrees), leaving only the pre-push hook's temporary worktrees untouched.
		if e.prunable || !exists(e.path) || e.path == r.primary {
			continue
		}
		if env.PushRoot != "" && filepath.Dir(e.path) == env.PushRoot {
			continue
		}
		if err := bound(e.path, opts.TargetBudget, false); err != nil {
			return result, err
		}
		linkedTargets = append(linkedTargets, filepath.Join(e.path, "target"))
	}
	if opts.TotalTargetBudget > 0 {
		totalActions, err := boundTotalTargets(linkedTargets, opts.TotalTargetBudget, opts.DryRun, skipTargets, dryFreed)
		result.Targets = append(result.Targets, totalActions...)
		if err != nil {
			return result, err
		}
	}
	if opts.GoCacheBudget > 0 {
		result.GoCache, err = boundGoCache(ctx, env, opts.GoCacheBudget, opts.DryRun)
		if err != nil {
			return result, err
		}
	}
	if opts.GoModCacheBudget > 0 {
		result.GoModCache, err = boundGoModCache(ctx, env, opts.GoModCacheBudget, opts.DryRun)
		if err != nil {
			return result, err
		}
	}
	if opts.DockerVolumes {
		docker := pruneDockerVolumes(ctx, env, opts.DryRun)
		result.Docker = &docker
	}
	broken, why, err := r.sccacheBroken(ctx)
	if err != nil {
		return result, err
	}
	if broken != "" {
		result.SccacheRemoved, result.SccacheWhy = broken, why
		if !opts.DryRun {
			if err := r.removeSccacheConfig(); err != nil {
				return result, err
			}
		}
	}
	branches, err := git(ctx, r.primary, "for-each-ref", "--format=%(refname:short)", "refs/heads/lane/")
	if err != nil {
		return result, err
	}
	for _, b := range strings.Fields(branches) {
		if !checkedOut[b] {
			result.LaneBranches = append(result.LaneBranches, b)
		}
	}
	return result, nil
}

// Freed is the space prune freed, or would free, on the file systems it measures: Docker's
// volumes are not counted.
func (p PruneResult) Freed() int64 {
	freed := p.Bytes
	targets := slices.Clone(p.Targets)
	if p.Primary != nil {
		targets = append(targets, *p.Primary)
	}
	for _, t := range targets {
		if t.Action != "locked" {
			freed += t.Freed
		}
	}
	for _, a := range p.Aged {
		if !a.Locked {
			freed += a.Freed
		}
	}
	if p.GoCache != nil && p.GoCache.Cleaned {
		freed += p.GoCache.Freed
	}
	if p.GoModCache != nil && p.GoModCache.Cleaned {
		freed += p.GoModCache.Freed
	}
	return freed
}

// Summary is one line on what prune freed, or "" when it freed nothing.
func (p PruneResult) Summary() string {
	var parts []string
	if freed := p.Freed(); freed > 0 {
		parts = append(parts, fmt.Sprintf("freed %.1f GiB", float64(freed)/float64(GiB)))
	}
	if p.Docker != nil && p.Docker.Volumes > 0 {
		volumes := fmt.Sprintf("removed %d Docker volumes", p.Docker.Volumes)
		if p.Docker.Reclaimed != "" {
			volumes += ", " + p.Docker.Reclaimed
		}
		parts = append(parts, volumes)
	}
	return strings.Join(parts, "; ")
}

func (p *PruneResult) countLegacy(paths []string) {
	for _, path := range paths {
		p.LegacyKept++
		p.LegacyBytes += diskUsage(path, nil)
	}
}

// newest is the latest modification time of the entries; the hook remakes the snapshot each
// time it runs.
func newest(paths []string) time.Time {
	var latest time.Time
	for _, path := range paths {
		if info, err := os.Lstat(path); err == nil && info.ModTime().After(latest) {
			latest = info.ModTime()
		}
	}
	return latest
}

// liveKeys are the hook keys of the common git dir and of every worktree git dir that git
// worktree prune keeps: one that is locked or whose worktree still exists.
func (r repo) liveKeys(ctx context.Context) (map[string]bool, error) {
	live := map[string]bool{HookKey(r.common): true}
	admin, err := os.ReadDir(filepath.Join(r.common, "worktrees"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, a := range admin {
		dir := filepath.Join(r.common, "worktrees", a.Name())
		pointer, err := os.ReadFile(filepath.Join(dir, "gitdir")) // #nosec G304 -- git's own record of the worktree.
		target := strings.TrimSpace(string(pointer))
		if !filepath.IsAbs(target) {
			target = filepath.Join(dir, target)
		}
		if exists(filepath.Join(dir, "locked")) || (err == nil && exists(target)) {
			live[HookKey(dir)] = true
		}
	}
	entries, err := r.entries(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if gitDir, err := git(ctx, e.path, "rev-parse", "--absolute-git-dir"); err == nil {
			live[HookKey(gitDir)] = true
		}
	}
	return live, nil
}
