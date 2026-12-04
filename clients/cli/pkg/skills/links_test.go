package skills

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestStatusReportsEachAgentLink pins what status says about the per-agent
// links: an installed copy an agent cannot see (no link, or a link to the
// wrong place) needs forge skills install, while an agent that is not on this
// host, a shared skills directory, or a real directory the user put there does
// not.
func TestStatusReportsEachAgentLink(t *testing.T) {
	set := []Skill{{Frontmatter: Frontmatter{Name: "alpha"}, Files: map[string][]byte{"SKILL.md": []byte("x")}}}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(home, set); err != nil {
		t.Fatal(err)
	}
	links := Status(home, set)[0].Links
	if links[".claude/skills"] != "linked" || links[".codex/skills"] != "absent" {
		t.Fatalf("after install: %v", links)
	}
	if ok, _ := Summary(Status(home, set)); !ok {
		t.Fatal("a fresh install must be current")
	}

	link := filepath.Join(home, ".claude", "skills", "alpha")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	entries := Status(home, set)
	if entries[0].Links[".claude/skills"] != "missing" {
		t.Fatalf("missing link: %v", entries[0].Links)
	}
	if ok, message := Summary(entries); ok || !strings.Contains(message, "alpha") {
		t.Fatalf("a skill Claude cannot see is not current: ok=%t %s", ok, message)
	}

	if err := os.Symlink("/elsewhere/alpha", link); err != nil {
		t.Fatal(err)
	}
	if state := Status(home, set)[0].Links[".claude/skills"]; state != "wrong: points at /elsewhere/alpha" {
		t.Fatalf("wrong link: %q", state)
	}
	if _, err := Install(home, set); err != nil {
		t.Fatal(err)
	}
	if ok, _ := Summary(Status(home, set)); !ok {
		t.Fatal("install must repair the link")
	}

	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(link, 0o755); err != nil {
		t.Fatal(err)
	}
	entries = Status(home, set)
	if state := entries[0].Links[".claude/skills"]; state != "kept: a real directory is already there" {
		t.Fatalf("user directory: %q", state)
	}
	if ok, _ := Summary(entries); !ok {
		t.Fatal("a directory the user made is theirs, not a stale install")
	}
}

// TestInstallKeepsTheOldCopyWhenTheSwapFails pins that replacing an installed
// skill is all or nothing: if moving the new copy into place fails, the old
// copy is put back rather than deleted.
func TestInstallKeepsTheOldCopyWhenTheSwapFails(t *testing.T) {
	home := t.TempDir()
	old := []Skill{{Frontmatter: Frontmatter{Name: "alpha"}, Files: map[string][]byte{"SKILL.md": []byte("old")}}}
	if _, err := Install(home, old); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, CanonicalDir, "alpha")
	previous := rename
	defer func() { rename = previous }()
	rename = func(from, to string) error {
		if to == dir && strings.Contains(from, ".alpha.sw-") {
			return os.ErrPermission
		}
		return previous(from, to)
	}
	updated := []Skill{{Frontmatter: Frontmatter{Name: "alpha"}, Files: map[string][]byte{"SKILL.md": []byte("new")}}}
	if _, err := Install(home, updated); err == nil {
		t.Fatal("the failed swap must be reported")
	}
	data, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil || string(data) != "old" {
		t.Fatalf("old copy lost: %q %v", data, err)
	}
}

func TestNestedHarnessLinksAndUninstall(t *testing.T) {
	set := []Skill{{Frontmatter: Frontmatter{Name: "sw-test"}, Files: map[string][]byte{"SKILL.md": []byte("hello\n")}}}
	home := t.TempDir()
	for _, parent := range []string{".claude", ".cursor", ".config/opencode", ".pi/agent"} {
		if err := os.MkdirAll(filepath.Join(home, parent), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if AnyInstalled(home, set) {
		t.Fatal("AnyInstalled must be false before install")
	}

	// Place a user-owned unrelated skill and a user-owned directory under .cursor/skills/sw-test.
	userSkill := filepath.Join(home, CanonicalDir, "my-custom-skill")
	if err := os.MkdirAll(userSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	userCursorDir := filepath.Join(home, ".cursor", "skills", "sw-test")
	if err := os.MkdirAll(userCursorDir, 0o755); err != nil {
		t.Fatal(err)
	}

	entries, err := Install(home, set)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !AnyInstalled(home, set) {
		t.Fatal("AnyInstalled must be true after install")
	}
	links := entries[0].Links
	if links[".claude/skills"] != "linked" || links[".config/opencode/skills"] != "linked" || links[".pi/agent/skills"] != "linked" {
		t.Fatalf("expected nested harness symlinks to be linked: %v", links)
	}
	if links[".codex/skills"] != "absent" {
		t.Fatalf("absent harness must not be created: %v", links)
	}
	if !strings.HasPrefix(links[".cursor/skills"], "kept:") {
		t.Fatalf("user directory must be kept: %v", links)
	}

	// Verify depth-3 relative symlink actually resolves to SKILL.md.
	ocTarget, err := os.Readlink(filepath.Join(home, ".config/opencode/skills/sw-test"))
	if err != nil || ocTarget != filepath.Join("..", "..", "..", CanonicalDir, "sw-test") {
		t.Fatalf("unexpected opencode symlink target: %q err=%v", ocTarget, err)
	}
	if got, err := os.ReadFile(filepath.Join(home, ".config/opencode/skills/sw-test/SKILL.md")); err != nil || string(got) != "hello\n" {
		t.Fatalf("opencode symlink does not resolve to SKILL.md: %q err=%v", got, err)
	}

	// Uninstall removes managed skill + managed symlinks, preserving user dirs and unrelated skills.
	removed, err := Uninstall(home, set)
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	if removed[0].State != StateRemoved {
		t.Fatalf("expected StateRemoved, got %q", removed[0].State)
	}
	if removed[0].Links[".config/opencode/skills"] != "removed" || removed[0].Links[".claude/skills"] != "removed" {
		t.Fatalf("expected managed symlinks removed: %v", removed[0].Links)
	}
	if AnyInstalled(home, set) {
		t.Fatal("AnyInstalled must be false after uninstall")
	}
	if _, err := os.Stat(userSkill); err != nil {
		t.Fatalf("unrelated user skill was removed: %v", err)
	}
	if _, err := os.Stat(userCursorDir); err != nil {
		t.Fatalf("user-owned real directory in .cursor/skills was removed: %v", err)
	}
}

func TestAlternateClaudeProfileDirsLinkedAndUninstalled(t *testing.T) {
	set := []Skill{{Frontmatter: Frontmatter{Name: "sw-test"}, Files: map[string][]byte{"SKILL.md": []byte("hello\n")}}}
	home := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", filepath.Join(home, ".custom-claude"))
	for _, dir := range []string{".claude", ".claude-personal", ".claude-work", ".custom-claude"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	entries, err := Install(home, set)
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	for _, wantKey := range []string{".claude/skills", ".claude-personal/skills", ".claude-work/skills", ".custom-claude/skills"} {
		if got := entries[0].Links[wantKey]; got != "linked" {
			t.Fatalf("expected %s to be linked, got %q (all=%v)", wantKey, got, entries[0].Links)
		}
		if _, err := os.Stat(filepath.Join(home, wantKey, "sw-test", "SKILL.md")); err != nil {
			t.Fatalf("%s symlink unreadable: %v", wantKey, err)
		}
	}

	removed, err := Uninstall(home, set)
	if err != nil {
		t.Fatalf("Uninstall failed: %v", err)
	}
	for _, wantKey := range []string{".claude/skills", ".claude-personal/skills", ".claude-work/skills", ".custom-claude/skills"} {
		if got := removed[0].Links[wantKey]; got != "removed" {
			t.Fatalf("expected %s to be removed, got %q", wantKey, got)
		}
	}
}
