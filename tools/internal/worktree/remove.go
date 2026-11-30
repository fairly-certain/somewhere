package worktree

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
)

// dirPattern is a worktree folder name remove accepts: one path element, no traversal.
var dirPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// Remove removes the worktree <primary>/.claude/worktrees/<name>, its branch and its hook cache
// entries. Without force it refuses a dirty tree, a tip the local main does not hold, and the
// deletion of an adopted branch, which it keeps. It checks everything before it deletes
// anything, says the tip of each thing before it deletes it, and on a failure the steps it
// already said are the ones done.
func Remove(ctx context.Context, env Env, name string, force bool) error {
	if !dirPattern.MatchString(name) {
		return fmt.Errorf("name %q is not a worktree folder under %s", name, worktreesDir)
	}
	r, err := open(ctx, env)
	if err != nil {
		return err
	}
	path := filepath.Join(r.root(), name)
	// No link on the way from the checkout to the worktree: a link would point remove at a
	// worktree outside .claude/worktrees.
	for _, p := range []string{filepath.Join(r.primary, ".claude"), r.root(), path} {
		info, err := os.Lstat(p)
		if err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symbolic link; remove only removes a worktree inside %s", p, r.root())
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	missing := !exists(path)
	entries, err := r.entries(ctx)
	if err != nil {
		return err
	}
	var found *entry
	for i := range entries {
		// git's own record of the path, compared exactly, with no link resolved.
		if i > 0 && entries[i].path == path {
			found = &entries[i]
		}
	}
	if found == nil || path == r.primary {
		return fmt.Errorf("%s is not an agent worktree of %s", path, r.primary)
	}
	if found.locked {
		return fmt.Errorf("%s is locked; git worktree unlock it first if it is no longer in use", path)
	}
	admin := r.adminDir(path)
	if admin == "" {
		return fmt.Errorf("git keeps no git dir for %s", path)
	}
	for _, other := range entries {
		if other.path != path && found.branch != "" && other.branch == found.branch {
			return fmt.Errorf("%s is also checked out at %s", found.branch, other.path)
		}
	}
	adopted := exists(filepath.Join(admin, AdoptedFile))
	keepBranch := found.branch == "" || found.branch == "main" || (adopted && !force)
	if !force {
		if !missing {
			status, err := git(ctx, path, "status", "--porcelain")
			if err != nil {
				return err
			}
			if status != "" {
				return fmt.Errorf("%s has uncommitted changes; commit them or pass --force", path)
			}
		}
		// The tip survives on a branch that is kept; otherwise main must hold it.
		if !keepBranch || found.branch == "" {
			if _, err := git(ctx, r.primary, "merge-base", "--is-ancestor", found.head, "main"); err != nil {
				return fmt.Errorf("the tip %.12s of %s is not in the local main; land it or pass --force: %w", found.head, path, err)
			}
		}
	}

	key := HookKey(admin)
	env.say("deleting worktree %s at tip %s", path, found.head)
	if missing {
		_, err = git(ctx, r.primary, "worktree", "prune")
		if err == nil && r.adminDir(path) != "" {
			err = fmt.Errorf("git worktree prune kept the record of %s", path)
		}
	} else {
		args := []string{"worktree", "remove", path}
		if force {
			args = []string{"worktree", "remove", "--force", path}
		}
		_, err = git(ctx, r.primary, args...)
	}
	if err != nil {
		return fmt.Errorf("removing the worktree, nothing deleted yet: %w", err)
	}
	env.say("deleted worktree %s", path)
	switch {
	case found.branch == "":
		env.say("no branch: the worktree was detached")
	case keepBranch:
		env.say("kept branch %s at %s: the worktree adopted it; --force deletes it", found.branch, found.head)
	default:
		env.say("deleting branch %s at tip %s", found.branch, found.head)
		if _, err := git(ctx, r.primary, "branch", "-D", found.branch); err != nil {
			return fmt.Errorf("the worktree is deleted; deleting its branch failed: %w", err)
		}
		env.say("deleted branch %s", found.branch)
	}
	for _, child := range []string{key, key + "-cargo-target", key + ".owner"} {
		target := filepath.Join(env.CacheRoot, child)
		if !exists(target) {
			continue
		}
		if err := os.RemoveAll(target); err != nil {
			return fmt.Errorf("the worktree and its branch are deleted; deleting the hook cache failed: %w", err)
		}
		env.say("deleted hook cache %s", target)
	}
	if _, err := git(ctx, r.primary, "worktree", "prune"); err != nil {
		return fmt.Errorf("everything is deleted; the final git worktree prune failed: %w", err)
	}
	// The last agent worktree takes the shared Cargo configuration with it.
	remaining, err := r.entries(ctx)
	if err != nil {
		return err
	}
	for _, e := range remaining {
		if filepath.Dir(e.path) == r.root() {
			return nil
		}
	}
	if exists(filepath.Join(r.primary, SccacheConfig)) {
		if err := r.removeSccacheConfig(); err != nil {
			return fmt.Errorf("everything is deleted; removing %s failed: %w", SccacheConfig, err)
		}
		env.say("deleted %s: no agent worktree is left", filepath.Join(r.primary, SccacheConfig))
	}
	return nil
}
