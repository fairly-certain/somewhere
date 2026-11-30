package lane

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// checkTools are the commands the pre-commit hook, the merge queue and make land,
// land-check and lane-grant build and run to judge a change, and the ones they run beside it:
// their code is the judge, so no builder lane may change it.
var checkTools = []string{"sw-lane", "sw-land", "sw-register", "sw-checks", "sw-worktree", "sw-dev-loop"}

// localModules maps in-repo Go module paths to their directory relative to the repository root.
var localModules = map[string]string{
	"github.com/fairly-certain/somewhere/tools":       "tools",
	"github.com/fairly-certain/somewhere/clients/cli": "clients/cli",
}

// toolPackage is one package in a check tool's dependency closure, as go list reports it.
type toolPackage struct {
	importPath, dir, module string
	standard                bool
	embeds, goFiles         []string
}

// checkToolClosure lists, for each check tool, every package it builds from.
func checkToolClosure(t *testing.T) map[string][]toolPackage {
	t.Helper()
	toolsRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	repoRoot := filepath.Dir(toolsRoot)
	out := map[string][]toolPackage{}
	for _, tool := range checkTools {
		cmd := exec.Command("go", "list", "-deps", "-f",
			"{{.ImportPath}}\t{{.Dir}}\t{{if .Module}}{{.Module.Path}}{{end}}\t{{.Standard}}\t{{join .EmbedFiles \",\"}}\t{{join .GoFiles \",\"}}",
			"./cmd/"+tool)
		cmd.Dir = toolsRoot
		data, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list -deps ./cmd/%s: %v", tool, err)
		}
		for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
			f := strings.Split(line, "\t")
			if len(f) != 6 {
				t.Fatalf("go list line %q", line)
			}
			p := toolPackage{importPath: f[0], dir: f[1], module: f[2], standard: f[3] == "true"}
			if f[4] != "" {
				p.embeds = strings.Split(f[4], ",")
			}
			if f[5] != "" {
				p.goFiles = strings.Split(f[5], ",")
			}
			if _, ok := localModules[p.module]; ok {
				rel, err := filepath.Rel(repoRoot, p.dir)
				if err != nil {
					t.Fatal(err)
				}
				p.dir = filepath.ToSlash(rel)
			}
			out[tool] = append(out[tool], p)
		}
	}
	return out
}

// Every in-repo package that a check tool builds from, and every file it embeds, is
// owned by the checks lane or the orchestrator: a builder lane that could change the judge's
// code could make it pass its own work (development-loop-plan.md, phase 4, item 5).
func TestTheCheckToolsBuildOnlyFromTheChecksLanesCode(t *testing.T) {
	m, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	judge := func(tool, what, path string) {
		t.Helper()
		owner, _, err := m.Owner(path)
		if err != nil || (owner != "checks" && owner != Orchestrator) {
			t.Errorf("%s builds from %s %s, owned by %q (%v): only checks or the orchestrator may own the judge's code", tool, what, path, owner, err)
		}
	}
	for tool, packages := range checkToolClosure(t) {
		for _, p := range packages {
			if _, ok := localModules[p.module]; !ok {
				continue
			}
			for _, f := range p.goFiles {
				judge(tool, "the package "+p.importPath+", file", p.dir+"/"+f)
			}
			for _, e := range p.embeds {
				judge(tool, "the embedded file", p.dir+"/"+e)
			}
		}
	}
}

// CheckToolModules is every external module that a check tool builds from: a lane's
// require change to one of them needs a grant. It cannot go stale: this test holds it to go
// list.
func TestCheckToolModulesIsTheClosure(t *testing.T) {
	var got []string
	for _, packages := range checkToolClosure(t) {
		for _, p := range packages {
			if _, local := localModules[p.module]; !p.standard && p.module != "" && !local && !slices.Contains(got, p.module) {
				got = append(got, p.module)
			}
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, CheckToolModules) {
		t.Fatalf("the check tools build from the modules %q; CheckToolModules in gomod.go says %q", got, CheckToolModules)
	}
}
