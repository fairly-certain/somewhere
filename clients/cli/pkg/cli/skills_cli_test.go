package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/skills"
)

// TestEmbeddedSkillsMatchTheCommandTree is the drift guard: every `forge ...`
// line in a shipped SKILL.md must resolve against this build's commands and
// flags, so renaming a flag without updating the skills fails the build.
func TestEmbeddedSkillsMatchTheCommandTree(t *testing.T) {
	set, err := skills.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if problems := LintSkills(set); len(problems) > 0 {
		for _, problem := range problems {
			t.Error(problem.String())
		}
	}
	if len(skills.Invocations(set)) == 0 {
		t.Fatal("expected the skills to mention forge commands")
	}
}

func TestSkillLintCatchesUnknownCommandsAndFlags(t *testing.T) {
	body := "```sh\nforge machine create x --branch INT-1 --from base\nforge machine crate x\nforge machine wake --nope\nforge machine list|inspect|wake\n```\n"
	set, err := skills.Load(fstest.MapFS{"skills/one/SKILL.md": &fstest.MapFile{Data: []byte("---\nname: one\ndescription: d\n---\n" + body)}}, "skills")
	if err != nil {
		t.Fatal(err)
	}
	problems := LintSkills(set)
	if len(problems) != 2 {
		t.Fatalf("problems = %v", problems)
	}
	if !strings.Contains(problems[0].Message, `"crate" is not a sub-command`) || !strings.Contains(problems[1].Message, "unknown flag --nope") {
		t.Fatalf("problems = %v", problems)
	}
}

var repoPathPattern = regexp.MustCompile("`((?:docs|clients|runtime|tools|\\.agents)/[A-Za-z0-9_./-]+|README\\.md|HERDR\\.md)`")

// TestEmbeddedSkillsReferenceExistingRepositoryFiles keeps doc paths in skills
// pointing at files that exist in this checkout.
func TestEmbeddedSkillsReferenceExistingRepositoryFiles(t *testing.T) {
	set, err := skills.Embedded()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "..", "..")
	for _, skill := range set {
		for _, match := range repoPathPattern.FindAllStringSubmatch(skill.Body, -1) {
			target := match[1]
			if strings.Contains(target, "<") {
				continue
			}
			if _, err := os.Stat(filepath.Join(root, target)); err != nil {
				t.Errorf("%s references %s which does not exist", skill.Name, target)
			}
		}
	}
}

func TestSkillsCommandsRunAgainstATemporaryHome(t *testing.T) {
	home := t.TempDir()
	if stdout, _, err := execute(t, "skills", "status", "--home", home); err == nil || !strings.Contains(stdout, "missing") {
		t.Fatalf("status before install: err=%v stdout=%q", err, stdout)
	}
	// Scripts read the structured form, so it must fail the same way.
	if stdout, _, err := execute(t, "skills", "status", "--home", home, "--output", "json"); err == nil || !strings.Contains(stdout, `"state": "missing"`) {
		t.Fatalf("json status before install: err=%v stdout=%q", err, stdout)
	}
	if stdout, _, err := execute(t, "skills", "install", "--home", home); err != nil || !strings.Contains(stdout, "sw-machines") {
		t.Fatalf("install: err=%v stdout=%q", err, stdout)
	}
	if _, _, err := execute(t, "skills", "status", "--home", home); err != nil {
		t.Fatalf("status after install: %v", err)
	}
	if _, _, err := execute(t, "skills", "status", "--home", home, "--output", "json"); err != nil {
		t.Fatalf("json status after install: %v", err)
	}
	if stdout, _, err := execute(t, "skills", "install", "--home", home, "--output", "quiet"); err != nil || stdout != "" {
		t.Fatalf("quiet reinstall must print nothing: err=%v stdout=%q", err, stdout)
	}
	if stdout, _, err := execute(t, "skills", "lint"); err != nil || !strings.Contains(stdout, "valid") {
		t.Fatalf("lint: err=%v stdout=%q", err, stdout)
	}
	if stdout, _, err := execute(t, "skills", "list", "--output", "quiet"); err != nil || !strings.Contains(stdout, "sw-machines\n") {
		t.Fatalf("list: err=%v stdout=%q", err, stdout)
	}
}
