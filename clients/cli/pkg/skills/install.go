package skills

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Layout describes where skills live in a home directory.
//
// The canonical copy goes to ~/.agents/skills/<name>, the user-level location
// the Agent Skills ecosystem shares (Codex reads it directly). Claude Code reads
// ~/.claude/skills, and older Codex builds ~/.codex/skills, so each of those
// gets a relative symlink per skill when the directory is local to this home.
// When such a directory is itself a symlink (a guest shares the host's
// ~/.claude), it is left alone and reported: the host's copy serves both.
const (
	CanonicalDir = ".agents/skills"
)

// State of one installed skill relative to the embedded copy.
type State string

const (
	StateCurrent State = "current"
	StateStale   State = "stale"
	StateMissing State = "missing"
	StateForeign State = "foreign" // something that is not a plain directory sits at the path
	StateRemoved State = "removed"
)

// Entry is one skill's install state in a home directory.
type Entry struct {
	Name  string `json:"name" yaml:"name"`
	Path  string `json:"path" yaml:"path"`
	State State  `json:"state" yaml:"state"`
	// Links lists the per-agent link directories and their state: "linked",
	// "shared" (directory is a symlink to another home), "absent" (parent
	// agent directory does not exist), "kept: ..." (a real directory the user
	// made), "missing" or "wrong: ..." (the agent cannot see the installed
	// copy; install repairs both), or an error text from install.
	Links map[string]string `json:"links,omitempty" yaml:"links,omitempty"`
}

// Install writes every skill under home and refreshes the per-agent links.
// Each skill directory is replaced atomically (staged sibling, then rename) so
// an agent never reads a half-written SKILL.md. It refuses to replace anything
// at the canonical path that is not a directory or a symlink.
func Install(home string, skills []Skill) ([]Entry, error) {
	canonical := filepath.Join(home, CanonicalDir)
	if err := os.MkdirAll(canonical, 0o755); err != nil {
		return nil, fmt.Errorf("create %s: %w", canonical, err)
	}
	var entries []Entry
	var failures []error
	linkDirs := discoverLinkDirs(home)
	for _, skill := range skills {
		dir := filepath.Join(canonical, skill.Name)
		entry := Entry{Name: skill.Name, Path: dir, Links: map[string]string{}}
		before := stateOf(dir, skill)
		if before == StateForeign {
			failures = append(failures, fmt.Errorf("%s: %s is not a directory; refusing to replace it", skill.Name, dir))
			entry.State = StateForeign
			entries = append(entries, entry)
			continue
		}
		if before != StateCurrent {
			if err := replaceDirectory(dir, skill); err != nil {
				failures = append(failures, fmt.Errorf("%s: %w", skill.Name, err))
				entry.State = before
				entries = append(entries, entry)
				continue
			}
		}
		entry.State = StateCurrent
		for _, linkDir := range linkDirs {
			entry.Links[linkDir] = linkSkill(home, linkDir, skill.Name)
		}
		entries = append(entries, entry)
	}
	return entries, errors.Join(failures...)
}

// Uninstall removes Somewhere-managed skill directories under CanonicalDir and
// any per-agent symlinks pointing at them, leaving unrelated user skills and
// non-symlink agent directories untouched.
func Uninstall(home string, skills []Skill) ([]Entry, error) {
	canonical := filepath.Join(home, CanonicalDir)
	entries := make([]Entry, 0, len(skills))
	var failures []error
	linkDirs := discoverLinkDirs(home)
	for _, skill := range skills {
		dir := filepath.Join(canonical, skill.Name)
		entry := Entry{Name: skill.Name, Path: dir, Links: map[string]string{}}
		for _, linkDir := range linkDirs {
			entry.Links[linkDir] = unlinkSkill(home, linkDir, skill.Name)
		}
		info, err := os.Lstat(dir)
		switch {
		case errors.Is(err, os.ErrNotExist):
			entry.State = StateMissing
		case err != nil:
			failures = append(failures, fmt.Errorf("%s: %w", skill.Name, err))
			entry.State = StateForeign
		case info.Mode()&os.ModeSymlink != 0:
			if rmErr := os.Remove(dir); rmErr != nil {
				failures = append(failures, fmt.Errorf("%s: %w", skill.Name, rmErr))
				entry.State = StateForeign
			} else {
				entry.State = StateRemoved
			}
		case !info.IsDir():
			failures = append(failures, fmt.Errorf("%s: %s is not a directory; refusing to remove it", skill.Name, dir))
			entry.State = StateForeign
		default:
			if rmErr := os.RemoveAll(dir); rmErr != nil {
				failures = append(failures, fmt.Errorf("%s: %w", skill.Name, rmErr))
				entry.State = StateStale
			} else {
				entry.State = StateRemoved
			}
		}
		entries = append(entries, entry)
	}
	return entries, errors.Join(failures...)
}

func replaceDirectory(dir string, skill Skill) error {
	parent := filepath.Dir(dir)
	staged, err := os.MkdirTemp(parent, "."+skill.Name+".sw-")
	if err != nil {
		return err
	}
	cleanup := func() { _ = os.RemoveAll(staged) }
	for name, data := range skill.Files {
		target := filepath.Join(staged, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			cleanup()
			return err
		}
		mode := os.FileMode(0o644)
		if strings.HasPrefix(name, "scripts/") {
			mode = 0o755
		}
		if err := os.WriteFile(target, data, mode); err != nil { //nolint:forbidigo // debt(files): writes a skill file with no fsync before the directory swap
			cleanup()
			return err
		}
	}
	if err := os.Chmod(staged, 0o755); err != nil {
		cleanup()
		return err
	}
	backupRoot := ""
	old := ""
	if info, err := os.Lstat(dir); err == nil {
		if info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			backupRoot, err = os.MkdirTemp(parent, ".sw-old-"+skill.Name+"-")
			if err != nil {
				cleanup()
				return err
			}
			old = filepath.Join(backupRoot, "prev")
			if err := rename(dir, old); err != nil {
				_ = os.RemoveAll(backupRoot)
				cleanup()
				return err
			}
		} else if err := os.Remove(dir); err != nil {
			cleanup()
			return err
		}
	}
	if err := rename(staged, dir); err != nil {
		cleanup()
		// Put the previous copy back: a failed update must not uninstall it.
		if old != "" {
			if restoreErr := rename(old, dir); restoreErr != nil {
				return errors.Join(err, restoreErr)
			}
			_ = os.RemoveAll(backupRoot)
		}
		return err
	}
	if backupRoot != "" {
		_ = os.RemoveAll(backupRoot)
	}
	return nil
}

// rename is os.Rename; tests replace it to fail the final swap.
var rename = os.Rename //nolint:forbidigo // debt(files): the directory swap seam renames unsynced skill files into place
