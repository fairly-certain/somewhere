package checktier

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// TestGoModuleDependantsMatchesGoMod proves that goModuleDependants stays exact against the
// repository's real go.mod files: if a module adds a dependency on another repo module, this
// test fails immediately so affected-module scoping never misses a dependant.
func TestGoModuleDependantsMatchesGoMod(t *testing.T) {
	root := repositoryRoot()
	// Compute direct reverse edges from each module's go.mod.
	rev := map[string]map[string]bool{}
	for _, m := range GoModules {
		rev[m.Dir] = map[string]bool{m.Dir: true}
	}
	for _, consumer := range GoModules {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(consumer.Dir), "go.mod"))
		if err != nil {
			t.Fatalf("read %s/go.mod: %v", consumer.Dir, err)
		}
		text := string(raw)
		for _, dep := range GoModules {
			if dep.Dir == consumer.Dir {
				continue
			}
			if strings.Contains(text, dep.Path) {
				rev[dep.Dir][consumer.Dir] = true
			}
		}
	}
	// Transitive closure of reverse dependencies.
	for _, mod := range GoModules {
		seen := map[string]bool{mod.Dir: true}
		queue := []string{mod.Dir}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for next := range rev[cur] {
				if !seen[next] {
					seen[next] = true
					queue = append(queue, next)
				}
			}
		}
		var want []string
		for _, m := range GoModules {
			if seen[m.Dir] {
				want = append(want, m.Dir)
			}
		}
		if got := goModuleDependants[mod.Dir]; !slices.Equal(got, want) {
			t.Errorf("goModuleDependants[%q] = %v, want %v (from go.mod)", mod.Dir, got, want)
		}
	}
}

// TestNeedsCratesEquivalence proves that whenever NeedsCrates returns false, Choose (for
// Check, Smoke and Targeted) and ChooseCI produce the exact same result with Crates == nil
// as with the full workspace metadata.
func TestNeedsCratesEquivalence(t *testing.T) {
	root, err := filepath.Abs(repositoryRoot())
	if err != nil {
		t.Fatal(err)
	}
	crates := workspaceCrates(t)

	nonRust := []string{
		"docs/README.md",
		"docs/somewhere-development-reference.md",
		"tools/internal/checktier/checktier.go",
		"clients/cli/pkg/kernel/intent.go",
		"runtime/internal/gateway/server.go",
		"tools/scripts/ast-grep.sh",
		"Makefile",
		"tools/mk/rust.mk",
		".github/workflows/somewhere-ci.yml",
		"lint/ast-grep/shell-timeout.yml",
		"sgconfig.yml",
		"spec/OperationFlow.tla",
		"contract/openapi.yaml",
		"blueprints/starter.env.ts",
		"tools/testdata/scorecard/thresholds.json",
		"docs/proposals/forge/core-platform/findings/F36.md",
		"unplaced/file.txt",
	}
	cases := [][]string{nil, nonRust}
	for _, f := range nonRust {
		cases = append(cases, []string{f})
	}
	for _, changed := range cases {
		if NeedsCrates(root, changed) {
			t.Fatalf("NeedsCrates(%v) = true, want false", changed)
		}
		for _, tier := range []Tier{Check, Smoke, Targeted} {
			in := Inputs{
				Base:     "base",
				Changed:  changed,
				Crates:   crates,
				Packages: testPackages,
				GOOS:     "linux",
				Tools:    Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true},
			}
			with := Choose(tier, in)
			withCI := ChooseCI(in)
			in.Crates = nil
			if without := Choose(tier, in); !reflect.DeepEqual(with, without) {
				t.Errorf("%s for %v: plan differs without Crates:\nwith:    %+v\nwithout: %+v", tier, changed, with, without)
			}
			if withoutCI := ChooseCI(in); !reflect.DeepEqual(withCI, withoutCI) {
				t.Errorf("ChooseCI for %v: scope differs without Crates: with=%+v without=%+v", changed, withCI, withoutCI)
			}
		}
	}

	// Every workspace file and every workspace member triggers NeedsCrates.
	for _, wf := range workspaceFiles {
		if !NeedsCrates(root, []string{wf}) {
			t.Errorf("NeedsCrates([%q]) = false, want true", wf)
		}
	}
	for _, c := range crates {
		f := c.Dir + "/src/lib.rs"
		if !NeedsCrates(root, []string{f}) {
			t.Errorf("NeedsCrates([%q]) = false, want true", f)
		}
	}
}

func TestAffectedGoModulesAndBuildScoping(t *testing.T) {
	modDirs := func(mods []GoModule) []string {
		out := make([]string, len(mods))
		for i, m := range mods {
			out[i] = m.Dir
		}
		return out
	}
	if got := modDirs(AffectedGoModules([]string{"tools/internal/checktier/checktier.go"})); !slices.Equal(got, []string{"tools"}) {
		t.Errorf("tools-only AffectedGoModules = %v, want [tools]", got)
	}
	if got := modDirs(AffectedGoModules([]string{"runtime/internal/gateway/x.go"})); !slices.Equal(got, []string{"runtime"}) {
		t.Errorf("runtime-only AffectedGoModules = %v, want [runtime]", got)
	}
	if got := modDirs(AffectedGoModules([]string{"clients/cli/pkg/clierror/error.go"})); !slices.Equal(got, []string{"clients/cli", "runtime", "tools"}) {
		t.Errorf("cli AffectedGoModules = %v, want [clients/cli runtime tools]", got)
	}
	if got := modDirs(DirectGoModules([]string{"clients/cli/pkg/clierror/error.go"})); !slices.Equal(got, []string{"clients/cli"}) {
		t.Errorf("cli DirectGoModules = %v, want [clients/cli]", got)
	}
	if got := AffectedGoModules([]string{"docs/README.md"}); len(got) != 0 {
		t.Errorf("docs-only AffectedGoModules = %v, want empty", got)
	}

	// tools-only smoke builds tools only, not clients/cli or runtime.
	toolsSmoke := choose(Smoke, "tools/internal/scorecard/record.go")
	has(t, toolsSmoke, "(cd tools && go build -buildvcs=false -o bin/compile/ ./...)")
	hasNot(t, toolsSmoke, "(cd clients/cli && go build", "(cd runtime && go build")

	// clients/cli smoke builds all three modules concurrently.
	cliSmoke := choose(Smoke, "clients/cli/pkg/kernel/intent.go")
	has(t, cliSmoke,
		"(cd clients/cli && go build -buildvcs=false -o bin/compile/ ./...)",
		"(cd runtime && go build -buildvcs=false -o bin/compile/ ./...)",
		"(cd tools && go build -buildvcs=false -o bin/compile/ ./...)",
	)

	// Cross-module triggers (contract/unplaced) still build all three modules.
	for _, f := range []string{"contract/openapi.yaml", "unplaced/file.txt"} {
		p := choose(Smoke, f)
		has(t, p,
			"(cd clients/cli && go build -buildvcs=false -o bin/compile/ ./...)",
			"(cd runtime && go build -buildvcs=false -o bin/compile/ ./...)",
			"(cd tools && go build -buildvcs=false -o bin/compile/ ./...)",
		)
	}
}

func TestConcurrentStepFlagsAndRustPreflight(t *testing.T) {
	goSmoke := choose(Smoke, "clients/cli/pkg/kernel/intent.go")
	if PlanNeedsRustPreflight(goSmoke.Steps) {
		t.Errorf("Go-only smoke should not need Rust preflight: %v", commands(goSmoke))
	}
	for _, s := range goSmoke.Steps {
		if !s.Concurrent {
			t.Errorf("expected Go/First smoke step to be Concurrent: %s", s.Command())
		}
		if strings.Contains(s.Command(), "golangci-lint") && s.Chain != golangciLintChain {
			t.Errorf("golangci-lint step chain = %q, want %q", s.Chain, golangciLintChain)
		}
	}

	docsSmoke := choose(Smoke, "docs/README.md")
	if PlanNeedsRustPreflight(docsSmoke.Steps) {
		t.Errorf("docs-only smoke should not need Rust preflight: %v", commands(docsSmoke))
	}

	rustSmoke := choose(Smoke, "families/pools/src/reset.rs")
	if !PlanNeedsRustPreflight(rustSmoke.Steps) {
		t.Errorf("Rust smoke must need Rust preflight")
	}
	for _, s := range rustSmoke.Steps {
		if s.Group == Rust && s.Concurrent {
			t.Errorf("Rust step must remain serial for Cargo target lock: %s", s.Command())
		}
	}
}
