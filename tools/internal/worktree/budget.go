package worktree

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"
)

// DefaultTargetBudgetGiB is the most a linked worktree's Cargo target directory may hold
// before prune trims it.
const DefaultTargetBudgetGiB = 25

// DefaultPrimaryTargetBudgetGiB is the most the primary checkout's Cargo target directory may
// hold before prune trims its debug profile.
const DefaultPrimaryTargetBudgetGiB = 60

// DefaultTotalTargetBudgetGiB is the most all linked worktrees' Cargo target directories may
// hold together before prune trims the least recently written unlocked ones.
const DefaultTotalTargetBudgetGiB = 80

// DefaultIncrementalDays is the age in days past which prune removes an incremental crate
// folder that no build has used.
const DefaultIncrementalDays = 3

// TargetAction is what prune did, or would do, to one worktree's target directory.
type TargetAction struct {
	Target string
	// Bytes is the target's size before, and Freed what the action frees.
	Bytes, Freed int64
	// Action is "incremental" (target/debug/incremental removed), "target" (the whole target
	// removed), "debug" (target/debug removed: the primary checkout's furthest step) or
	// "locked" (kept: a Cargo holds a lock in it).
	Action string
}

// AgedAction is what prune did, or would do, to the incremental crate folders of one target
// that no build has used for the age.
type AgedAction struct {
	Target string
	// Folders counts the crate folders, and Freed is their size.
	Folders int
	Freed   int64
	// Locked is true when a Cargo holds a lock in the target, so prune kept them.
	Locked bool
}

// boundTarget bounds one Cargo target directory. First, unless cutoff is zero, it removes each
// crate folder of debug/incremental and <triple>/debug/incremental last modified before
// cutoff: rustc adds a session folder to the crate folder at each incremental build, so its
// time is its last use. Then, when budget is not zero and the target still holds more, it
// removes debug/incremental and, if the target is still over, the whole target; for the
// primary checkout only target/debug, because its siblings hold the gates, dist and live-gate
// builds. It never touches a target while a Cargo holds one of its locks,
// target/<profile>/.cargo-lock, and holds those locks itself while it deletes, so no Cargo
// starts in the middle. With dryRun it deletes nothing and answers what it would do.
func boundTarget(target string, cutoff time.Time, budget int64, primary, dryRun bool) (*AgedAction, *TargetAction, error) {
	stale, err := staleIncremental(target, cutoff)
	if err != nil {
		return nil, nil, err
	}
	var size int64
	if budget > 0 {
		size = diskUsage(target, nil)
	}
	over := budget > 0 && size > budget
	if len(stale) == 0 && !over {
		return nil, nil, nil
	}
	release, held, err := lockTarget(target)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	var aged *AgedAction
	if len(stale) > 0 {
		aged = &AgedAction{Target: target, Folders: len(stale), Locked: held != ""}
	}
	var trim *TargetAction
	if over {
		trim = &TargetAction{Target: target, Bytes: size}
	}
	if held != "" {
		if trim != nil {
			trim.Action = "locked"
		}
		return aged, trim, nil
	}
	if aged != nil {
		for _, dir := range stale {
			aged.Freed += diskUsage(dir, nil)
			if !dryRun {
				if err := os.RemoveAll(dir); err != nil {
					return aged, nil, err
				}
			}
		}
		size -= aged.Freed
	}
	if !over || size <= budget {
		return aged, nil, nil
	}
	// A dry run left the stale folders in place: they are not counted twice.
	incremental := filepath.Join(target, "debug", "incremental")
	victim := incremental
	trim.Action, trim.Freed = "incremental", diskUsage(incremental, stale)
	switch {
	case size-trim.Freed <= budget:
	case primary:
		victim = filepath.Join(target, "debug")
		trim.Action, trim.Freed = "debug", diskUsage(victim, stale)
	default:
		victim = target
		trim.Action, trim.Freed = "target", size
	}
	if dryRun {
		return aged, trim, nil
	}
	return aged, trim, os.RemoveAll(victim)
}

// staleIncremental lists the crate folders of the target's debug incremental folders, its own
// and each target triple's, last modified before cutoff. A zero cutoff lists none.
func staleIncremental(target string, cutoff time.Time) ([]string, error) {
	if cutoff.IsZero() {
		return nil, nil
	}
	triples, err := filepath.Glob(filepath.Join(target, "*", "debug", "incremental"))
	if err != nil {
		return nil, err
	}
	var stale []string
	for _, dir := range append([]string{filepath.Join(target, "debug", "incremental")}, triples...) {
		children, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, child := range children {
			info, err := child.Info()
			if err == nil && child.IsDir() && info.ModTime().Before(cutoff) {
				stale = append(stale, filepath.Join(dir, child.Name()))
			}
		}
	}
	return stale, nil
}

// lockTarget takes, without waiting, every Cargo lock in the target: .cargo-lock in each
// profile folder, and in each profile folder under a target triple. It answers a function that
// releases them, and the first lock another process holds, or "".
func lockTarget(target string) (release func(), held string, err error) {
	var files []*os.File
	release = func() {
		for _, f := range files {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- a file descriptor fits an int.
			_ = f.Close()
		}
	}
	var locks []string
	for _, pattern := range []string{"*/.cargo-lock", "*/*/.cargo-lock"} {
		found, err := filepath.Glob(filepath.Join(target, pattern))
		if err != nil {
			return release, "", err
		}
		locks = append(locks, found...)
	}
	for _, lock := range locks {
		f, err := os.Open(lock) // #nosec G304 -- a lock file Cargo made in a worktree's target.
		if err != nil {
			release()
			return func() {}, "", err
		}
		files = append(files, f)
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits an int.
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return release, lock, nil
		}
		if err != nil {
			release()
			return func() {}, "", fmt.Errorf("locking %s: %w", lock, err)
		}
	}
	return release, "", nil
}

// targetNewest returns the latest modification time under dir, or the zero time if dir does
// not exist.
func targetNewest(dir string) time.Time {
	var latest time.Time
	_ = filepath.WalkDir(dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil {
			if info, ierr := d.Info(); ierr == nil && info.ModTime().After(latest) {
				latest = info.ModTime()
			}
		}
		return nil
	})
	return latest
}

// boundTotalTargets bounds the combined size of non-primary worktree target directories to
// totalBudget bytes by evicting the least recently modified unlocked targets first
// (debug/incremental before the whole target). skipTargets holds targets already marked for
// whole removal in a dry run; dryFreed holds bytes already marked for removal inside a target
// in a dry run so sizes are not double-counted.
func boundTotalTargets(targets []string, totalBudget int64, dryRun bool, skipTargets map[string]bool, dryFreed map[string]int64) ([]TargetAction, error) {
	if totalBudget <= 0 || len(targets) == 0 {
		return nil, nil
	}
	type candidate struct {
		target string
		bytes  int64
		newest time.Time
	}
	var candidates []candidate
	var total int64
	for _, target := range targets {
		if skipTargets[target] || !exists(target) {
			continue
		}
		sz := diskUsage(target, nil)
		if dryRun {
			sz = max(0, sz-dryFreed[target])
		}
		if sz == 0 {
			continue
		}
		candidates = append(candidates, candidate{target: target, bytes: sz, newest: targetNewest(target)})
		total += sz
	}
	if total <= totalBudget {
		return nil, nil
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].newest.Equal(candidates[j].newest) {
			return candidates[i].newest.Before(candidates[j].newest)
		}
		return candidates[i].target < candidates[j].target
	})
	var actions []TargetAction
	for _, c := range candidates {
		if total <= totalBudget {
			break
		}
		release, held, err := lockTarget(c.target)
		if err != nil {
			return actions, err
		}
		if held != "" {
			release()
			actions = append(actions, TargetAction{Target: c.target, Bytes: c.bytes, Action: "locked"})
			continue
		}
		incremental := filepath.Join(c.target, "debug", "incremental")
		incSize := diskUsage(incremental, nil)
		if dryRun && dryFreed[c.target] > 0 {
			// A prior dry-run pass already counted incremental removal.
			incSize = 0
		}
		action := TargetAction{Target: c.target, Bytes: c.bytes}
		victim := c.target
		if incSize > 0 && total-incSize <= totalBudget {
			victim = incremental
			action.Action, action.Freed = "incremental", incSize
		} else {
			action.Action, action.Freed = "target", c.bytes
		}
		if !dryRun {
			if err := os.RemoveAll(victim); err != nil {
				release()
				return actions, err
			}
		}
		release()
		total = max(0, total-action.Freed)
		actions = append(actions, action)
	}
	return actions, nil
}
