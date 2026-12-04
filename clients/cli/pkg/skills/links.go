package skills

import (
	"os"
	"path/filepath"
	"strings"
)

// LinkDirs are the per-agent directories that receive symlinks into CanonicalDir
// when their parent harness directory exists in the user's home.
var LinkDirs = []string{
	".claude/skills",
	".codex/skills",
	".cursor/skills",
	".config/opencode/skills",
	".pi/agent/skills",
}

// linkTarget is the relative symlink target an agent's skills directory holds so
// the link resolves both locally and when the home is reached through a mount.
func linkTarget(home, linkDir, name string) string {
	rel, err := filepath.Rel(filepath.Join(home, linkDir), filepath.Join(home, CanonicalDir, name))
	if err != nil {
		return filepath.Join("..", "..", CanonicalDir, name)
	}
	return rel
}

// linkState reports, without changing anything, whether the agent behind
// linkDir sees the installed copy of skill name.
func linkState(home, linkDir, name string) string {
	agentDir := filepath.Join(home, filepath.Dir(linkDir)) // e.g. ~/.claude, ~/.config/opencode
	if info, err := os.Lstat(agentDir); err != nil || !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return "absent"
	}
	if info, err := os.Lstat(filepath.Join(home, linkDir)); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "shared"
	}
	info, err := os.Lstat(filepath.Join(home, linkDir, name))
	if err != nil {
		return "missing"
	}
	if info.Mode()&os.ModeSymlink == 0 {
		return "kept: a real directory is already there"
	}
	current, err := os.Readlink(filepath.Join(home, linkDir, name))
	if err != nil || current != linkTarget(home, linkDir, name) {
		return "wrong: points at " + current
	}
	return "linked"
}

// unlinked reports whether some agent on this host cannot see the skill.
func unlinked(entry Entry) bool {
	for _, state := range entry.Links {
		if state == "missing" || strings.HasPrefix(state, "wrong: ") {
			return true
		}
	}
	return false
}

func linkSkill(home, linkDir, name string) string {
	state := linkState(home, linkDir, name)
	if state != "missing" && !strings.HasPrefix(state, "wrong: ") {
		return state
	}
	skillsDir := filepath.Join(home, linkDir)
	if err := os.MkdirAll(skillsDir, 0o755); err != nil {
		return "error: " + err.Error()
	}
	link := filepath.Join(skillsDir, name)
	if state != "missing" {
		if err := os.Remove(link); err != nil {
			return "error: " + err.Error()
		}
	}
	if err := os.Symlink(linkTarget(home, linkDir, name), link); err != nil {
		return "error: " + err.Error()
	}
	return "linked"
}

// unlinkSkill removes a per-agent symlink only when it points to Somewhere's
// canonical copy, preserving user-created directories, shared mounts, and foreign links.
func unlinkSkill(home, linkDir, name string) string {
	state := linkState(home, linkDir, name)
	if state != "linked" {
		return state
	}
	link := filepath.Join(home, linkDir, name)
	if err := os.Remove(link); err != nil {
		return "error: " + err.Error()
	}
	return "removed"
}
