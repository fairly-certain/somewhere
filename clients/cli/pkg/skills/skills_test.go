package skills

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestEmbeddedSkillsAreValid(t *testing.T) {
	set, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(set) == 0 {
		t.Fatal("no embedded skills")
	}
	if problems := Validate(set); len(problems) > 0 {
		t.Fatalf("embedded skills violate the specification: %v", problems)
	}
}

func fixture(name, frontmatter, body string) fstest.MapFS {
	return fstest.MapFS{"skills/" + name + "/SKILL.md": &fstest.MapFile{Data: []byte("---\n" + frontmatter + "\n---\n" + body)}}
}

func TestValidateRejectsSpecificationViolations(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"name mismatch":     fixture("one", "name: two\ndescription: d", "body"),
		"uppercase name":    fixture("One", "name: One\ndescription: d", "body"),
		"double hyphen":     fixture("a--b", "name: a--b\ndescription: d", "body"),
		"empty description": fixture("one", "name: one\ndescription: ''", "body"),
		"empty body":        fixture("one", "name: one\ndescription: d", "   \n"),
	}
	for label, fsys := range cases {
		set, err := Load(fsys, "skills")
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if problems := Validate(set); len(problems) == 0 {
			t.Errorf("%s: expected a problem", label)
		}
	}
}

func TestAllowedToolsAcceptsStringOrList(t *testing.T) {
	cases := map[string]string{
		"string": "allowed-tools: Read Bash(git:*)",
		"list":   "allowed-tools:\n  - Read\n  - Bash(git:*)",
	}
	for label, extra := range cases {
		set, err := Load(fixture("one", "name: one\ndescription: d\n"+extra, "body"), "skills")
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if got := set[0].AllowedTools; len(got) != 2 || got[0] != "Read" || got[1] != "Bash(git:*)" {
			t.Errorf("%s: allowed-tools=%q", label, got)
		}
	}
}

func TestInvocationsFindCommandsInCodeOnly(t *testing.T) {
	body := "Run `sw doctor` first, then sw machine list in prose is ignored.\n\n```sh\nsw qa submit --app <app> --yes && sw qa watch <url>\nsw stack logs mis|fe\n```\n"
	set, err := Load(fixture("one", "name: one\ndescription: d", body), "skills")
	if err != nil {
		t.Fatal(err)
	}
	found := Invocations(set)
	want := []string{"doctor", "qa submit --app <app> --yes", "qa watch <url>", "stack logs mis|fe"}
	if len(found) != len(want) {
		t.Fatalf("got %d invocations %+v, want %d", len(found), found, len(want))
	}
	for index, invocation := range found {
		joined := ""
		for i, arg := range invocation.Args {
			if i > 0 {
				joined += " "
			}
			joined += arg
		}
		if joined != want[index] {
			t.Errorf("invocation %d = %q, want %q", index, joined, want[index])
		}
	}
}

func TestInstallStatusAndLinks(t *testing.T) {
	home := t.TempDir()
	for _, dir := range []string{".claude", ".codex", ".cursor", ".config/opencode", ".pi/agent"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	set, err := Load(fstest.MapFS{
		"skills/one/SKILL.md":          &fstest.MapFile{Data: []byte("---\nname: one\ndescription: d\n---\nbody\n")},
		"skills/one/scripts/check.sh":  &fstest.MapFile{Data: []byte("#!/bin/sh\n")},
		"skills/two/SKILL.md":          &fstest.MapFile{Data: []byte("---\nname: two\ndescription: d\n---\nbody\n")},
		"skills/two/references/REF.md": &fstest.MapFile{Data: []byte("ref\n")},
	}, "skills")
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := Summary(Status(home, set)); ok {
		t.Fatal("nothing installed yet must not be current")
	}
	entries, err := Install(home, set)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.State != StateCurrent {
			t.Fatalf("%s state %s after install", entry.Name, entry.State)
		}
		for _, dir := range LinkDirs {
			if entry.Links[dir] != "linked" {
				t.Fatalf("%s %s = %q", entry.Name, dir, entry.Links[dir])
			}
		}
	}
	if info, err := os.Stat(filepath.Join(home, CanonicalDir, "one", "scripts", "check.sh")); err != nil || info.Mode()&0o111 == 0 {
		t.Fatalf("script not executable: %v %v", info, err)
	}
	target, err := os.Readlink(filepath.Join(home, ".claude", "skills", "two"))
	if err != nil || target != filepath.Join("..", "..", CanonicalDir, "two") {
		t.Fatalf("claude link = %q, %v", target, err)
	}
	if _, err := os.Stat(filepath.Join(home, ".codex", "skills", "two", "references", "REF.md")); err != nil {
		t.Fatalf("codex link does not resolve: %v", err)
	}
	if ok, message := Summary(Status(home, set)); !ok {
		t.Fatalf("expected current after install: %s", message)
	}
	// A changed embedded file makes the install stale; a stray file too.
	set[0].Files["SKILL.md"] = []byte("---\nname: one\ndescription: d\n---\nnew body\n")
	if state := Status(home, set)[0].State; state != StateStale {
		t.Fatalf("state after content change = %s", state)
	}
	if _, err := Install(home, set); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, CanonicalDir, "two", "extra.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if state := Status(home, set)[1].State; state != StateStale {
		t.Fatalf("state with extra file = %s", state)
	}
	if _, err := Install(home, set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, CanonicalDir, "two", "extra.md")); !os.IsNotExist(err) {
		t.Fatal("reinstall must drop stray files")
	}
}

func TestInstallLeavesSharedAgentDirectoriesAlone(t *testing.T) {
	home := t.TempDir()
	other := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(home, ".claude", "skills")); err != nil {
		t.Fatal(err)
	}
	set, _ := Load(fixture("one", "name: one\ndescription: d", "body"), "skills")
	entries, err := Install(home, set)
	if err != nil {
		t.Fatal(err)
	}
	if entries[0].Links[".claude/skills"] != "shared" || entries[0].Links[".codex/skills"] != "absent" {
		t.Fatalf("links = %v", entries[0].Links)
	}
	if items, _ := os.ReadDir(other); len(items) != 0 {
		t.Fatal("must not write into a shared skills directory")
	}
}

func TestInstallRefusesForeignPath(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, CanonicalDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, CanonicalDir, "one"), []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	set, _ := Load(fixture("one", "name: one\ndescription: d", "body"), "skills")
	if _, err := Install(home, set); err == nil {
		t.Fatal("a regular file at the skill path must be refused")
	}
}

func TestInstallReplacesASymlinkAtTheSkillPath(t *testing.T) {
	home := t.TempDir()
	checkout := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, CanonicalDir), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(checkout, filepath.Join(home, CanonicalDir, "one")); err != nil {
		t.Fatal(err)
	}
	set, _ := Load(fixture("one", "name: one\ndescription: d", "body"), "skills")
	if state := Status(home, set)[0].State; state != StateStale {
		t.Fatalf("symlink state = %s", state)
	}
	entries, err := Install(home, set)
	if err != nil || entries[0].State != StateCurrent {
		t.Fatalf("entries=%v err=%v", entries, err)
	}
	if info, err := os.Lstat(filepath.Join(home, CanonicalDir, "one")); err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		t.Fatalf("expected a real directory, got %v %v", info, err)
	}
	if items, _ := os.ReadDir(checkout); len(items) != 0 {
		t.Fatal("the symlink target must be untouched")
	}
}
