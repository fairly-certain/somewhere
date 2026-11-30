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
