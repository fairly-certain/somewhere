package skills

import (
	"os"
	"path/filepath"
	"strings"
)

// LinkDirs are the per-agent directories that receive symlinks into CanonicalDir.
var LinkDirs = []string{".claude/skills", ".codex/skills"}

// linkSkill points <home>/<linkDir>/<name> at the canonical copy with a
// relative target, so the link also resolves when the home is reached through
// a host mount. Returns a short status word for reporting.
// linkTarget is the relative symlink an agent's skills directory holds.
func linkTarget(name string) string { return filepath.Join("..", "..", CanonicalDir, name) }

// linkState reports, without changing anything, whether the agent behind
// linkDir sees the installed copy of skill name.
func linkState(home, linkDir, name string) string {
	agentDir := filepath.Join(home, filepath.Dir(linkDir)) // ~/.claude, ~/.codex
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
	if err != nil || current != linkTarget(name) {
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
	if err := os.Symlink(linkTarget(name), link); err != nil {
		return "error: " + err.Error()
	}
	return "linked"
}
