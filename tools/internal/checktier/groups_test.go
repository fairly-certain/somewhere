package checktier

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// stepOf is the plan's step whose command holds text.
func stepOf(t *testing.T, p Plan, text string) Step {
	t.Helper()
	for _, s := range p.Steps {
		if strings.Contains(s.Command(), text) {
			return s
		}
	}
	t.Fatalf("the %s plan has no step %q: %v", p.Tier, text, commands(p))
	return Step{}
}

// Each step is in its group, the critical ones are marked, and the steps are in the order the
// groups run: first, then rust and go, then last.
func TestStepsAreGroupedAndOrdered(t *testing.T) {
	p := choose(Targeted, "families/pools/src/reset.rs", "clients/cli/pkg/kernel/intent.go", "tools/scripts/install.sh",
		registers+"/findings/F192.md", "docs/somewhere-development-reference.md")
	for text, want := range map[string]struct {
		group    Group
		critical bool
	}{
		"bash -n tools/scripts/install.sh":                               {First, false},
		"shellcheck -x":                                                  {First, false},
		"tools/scripts/ast-grep.sh .":                                    {First, true},
		"typos@1":                                                        {First, false},
		"cargo fmt --check -p sw-family-pools":                           {First, false},
		"make registers-lint":                                            {First, false},
		"cargo check --workspace":                                        {Rust, true},
		"cargo clippy --locked --all-targets -p sw-family-pools":         {Rust, false},
		"tools/scripts/rust-test.sh --locked -p sw-family-pools":         {Rust, false},
		"make rust-boundary":                                             {Rust, true},
		"go build -buildvcs=false -o bin/compile/ ./...":                 {Go, true},
		"golangci-lint@v2 run --config ../../.golangci.yml ./pkg/kernel": {Go, false},
		"make go-boundary":                                               {Go, true},
		"GOOS=darwin go vet":                                             {Go, false},
		"make swd-rust":                                                  {Last, false},
		"make doc-links":                                                 {Last, false},
		"make scorecard-check":                                           {Last, false},
	} {
		if s := stepOf(t, p, text); s.Group != want.group || s.Critical != want.critical {
			t.Errorf("%s: group %s, critical %v; want %s, %v", text, s.Group, s.Critical, want.group, want.critical)
		}
	}
	rank := map[Group]int{First: 0, Rust: 1, Go: 2, Last: 3}
	for i := 1; i < len(p.Steps); i++ {
		if rank[p.Steps[i-1].Group] > rank[p.Steps[i].Group] {
			t.Errorf("step %d (%s) runs before step %d (%s)", i, p.Steps[i-1].Group, i+1, p.Steps[i].Group)
		}
	}
	// The cheap checks, cheapest first.
	var first []string
	for _, s := range p.Steps {
		if s.Group == First {
			first = append(first, s.Args[0]+" "+s.Args[1])
		}
	}
	if want := []string{"bash -n", "shellcheck -x", "tools/scripts/ast-grep.sh .", "uvx typos@1", "cargo fmt", "make registers-lint"}; !slices.Equal(first, want) {
		t.Errorf("the first group: %v, want %v", first, want)
	}
	said(t, p, "Order: first (6), then rust (")
	said(t, p, ") and go (")
	// Only the rust and last groups call cargo, so cargo's build lock never crosses groups.
	for _, s := range p.Steps {
		if s.Args[0] == "cargo" && s.Group != Rust && s.Group != Last && (s.Group != First || s.Args[1] != "fmt") {
			t.Errorf("%s calls cargo in the %s group", s.Command(), s.Group)
		}
	}
}

// The scorecard's steps are one chain, in order.
func TestTheScorecardStepsAreAChain(t *testing.T) {
	p := choose(Targeted, "tools/internal/scorecard/record.go")
	var chain []string
	for _, s := range p.Steps {
		if s.Chain == scorecardChain {
			chain = append(chain, s.Args[len(s.Args)-2])
		}
	}
	if want := []string{"-f", "eval-quick", "descriptor-counts", "scorecard-check"}; !slices.Equal(chain, want) {
		t.Errorf("the scorecard chain: %v, want %v", chain, want)
	}
}

// Smoke leaves a direct importer over the budget to targeted, and says so; a changed package
// is tested whatever its time, and a package the table does not name is within the budget.
func TestSmokeLeavesSlowImportersToTargeted(t *testing.T) {
	times := map[string]GoTime{"clients/cli/pkg/cli": {Seconds: 30.4}, "clients/cli/pkg/kernel": {Seconds: 500}, "tools/internal/gates": {Seconds: 30}}
	in := Inputs{Base: "base", Changed: []string{"clients/cli/pkg/kernel/intent.go"}, Packages: testPackages, GOOS: "linux",
		Tools: Tools{GolangciLint: "v2"}, GoTimes: times}
	smoke := Choose(Smoke, in)
	has(t, smoke, "(cd clients/cli && go test ./pkg/kernel)", "(cd tools && go test ./internal/gates)")
	said(t, smoke, "Go: importers over the 30 s budget, left to targeted: clients/cli/pkg/cli (30 s); SOMEWHERE_SMOKE_FULL_IMPORTERS=1 runs them in smoke")
	targeted := Choose(Targeted, in)
	has(t, targeted, "(cd clients/cli && go test ./pkg/kernel ./cmd/somewhere ./pkg/cli)", "(cd tools && go test ./cmd/sw-eval ./internal/gates)")
	hasNot(t, targeted, "./internal/scorecard", "go test ./...")
	if slices.ContainsFunc(targeted.Said, func(s string) bool { return strings.Contains(s, "budget") }) {
		t.Errorf("targeted leaves an importer out: %v", targeted.Said)
	}
	// The switch for the last guards, the pre-push hook and a land, turns the budget off.
	in.FullImporters = true
	full := Choose(Smoke, in)
	has(t, full, "(cd clients/cli && go test ./pkg/kernel ./pkg/cli)", "(cd tools && go test ./internal/gates)")
	said(t, full, "Go: SOMEWHERE_SMOKE_FULL_IMPORTERS=1: every direct importer's tests run, the 30 s budget is off")
	in.FullImporters, in.GoTimes = false, nil
	has(t, Choose(Smoke, in), "(cd clients/cli && go test ./pkg/kernel ./pkg/cli)", "(cd tools && go test ./internal/gates)")
}

// Every key of the committed table is a package of a Go module, a folder of Go files.
func TestTheGoTimesTableNamesOnlyPackages(t *testing.T) {
	times, err := GoTimes()
	if err != nil {
		t.Fatal(err)
	}
	if len(times) == 0 {
		t.Fatal("gotimes.json is empty: run make go-test-times")
	}
	root := repositoryRoot()
	for key, value := range times {
		if bad := packageProblem(root, key); bad != "" {
			t.Errorf("gotimes.json names %s, %s: run make go-test-times", key, bad)
		}
		if value.Commit == "" || value.Seconds < 0 {
			t.Errorf("gotimes.json: %s has no commit or a negative time: %+v", key, value)
		}
	}
	if packageProblem(root, "clients/cli/internal/no-such-package") == "" {
		t.Error("a missing folder is taken for a package")
	}
}

// packageProblem says why key is not a package rooted at root, or "".
func packageProblem(root, key string) string {
	if key == "" || filepath.IsAbs(key) || strings.Contains(key, "..") || strings.Contains(key, "testdata") {
		return "which is no path in the repository"
	}
	entries, err := os.ReadDir(filepath.Join(root, filepath.FromSlash(key)))
	if err != nil {
		return "which is no folder of the repository"
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".go") {
			return ""
		}
	}
	return "a folder with no Go file"
}

// go test -json's package events give each package's best time over the runs; test events
// and packages with no test files give none. The packages over RemeasureSeconds are those
// the target runs again.
func TestMeasureGoTimesReadsThePackageEvents(t *testing.T) {
	stream := strings.Join([]string{
		`{"Action":"run","Package":"` + cliModule + `/pkg/cli","Test":"TestA"}`,
		`{"Action":"pass","Package":"` + cliModule + `/pkg/cli","Test":"TestA","Elapsed":3}`,
		`{"Action":"pass","Package":"` + cliModule + `/pkg/cli","Elapsed":29.84}`,
		`{"Action":"fail","Package":"` + runtimeModule + `/internal/baseinputs","Elapsed":78.66}`,
		`{"Action":"skip","Package":"` + cliModule + `/cmd/none","Elapsed":0}`,
		`# a build line`,
	}, "\n")
	again := `{"Action":"pass","Package":"` + runtimeModule + `/internal/baseinputs","Elapsed":61.04}` + "\n" +
		`{"Action":"pass","Package":"` + cliModule + `/pkg/cli","Elapsed":31}`
	times, err := MeasureGoTimes("abc", strings.NewReader(stream), strings.NewReader(again))
	if err != nil {
		t.Fatal(err)
	}
	// The best of the runs.
	want := map[string]GoTime{"clients/cli/pkg/cli": {29.8, "abc"}, "runtime/internal/baseinputs": {61, "abc"}}
	if len(times) != len(want) || times["clients/cli/pkg/cli"] != want["clients/cli/pkg/cli"] || times["runtime/internal/baseinputs"] != want["runtime/internal/baseinputs"] {
		t.Errorf("times: %v, want %v", times, want)
	}
}

// The packages of a run over a time, as repository-relative package paths.
func TestSlowPackages(t *testing.T) {
	run := `{"Action":"pass","Package":"` + cliModule + `/pkg/cli","Elapsed":29.8}` + "\n" +
		`{"Action":"pass","Package":"` + runtimeModule + `/internal/stack","Elapsed":1.6}` + "\n" +
		`{"Action":"fail","Package":"` + runtimeModule + `/internal/baseinputs","Elapsed":78}`
	got, err := SlowPackages(strings.NewReader(run), RemeasureSeconds)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"clients/cli/pkg/cli", "runtime/internal/baseinputs"}; !slices.Equal(got, want) {
		t.Errorf("SlowPackages: %v, want %v", got, want)
	}
}

// Every Rust test run is built by RustTestCommand.
func TestRustTestCommand(t *testing.T) {
	for _, c := range []struct {
		crates, flags, testArgs []string
		want                    string
	}{
		{[]string{"a", "b"}, nil, nil, "tools/scripts/rust-test.sh --locked -p a -p b"},
		{[]string{"a"}, []string{"--lib"}, nil, "tools/scripts/rust-test.sh --locked --lib -p a"},
		{nil, []string{"--workspace"}, nil, "tools/scripts/rust-test.sh --locked --workspace"},
		{[]string{"s"}, []string{"--test", "sweep"}, []string{"sweep", "--nocapture"}, "tools/scripts/rust-test.sh --locked --test sweep -p s -- sweep --nocapture"},
	} {
		if got := strings.Join(RustTestCommand(c.crates, c.flags, c.testArgs), " "); got != c.want {
			t.Errorf("RustTestCommand(%v, %v, %v) = %q, want %q", c.crates, c.flags, c.testArgs, got, c.want)
		}
	}
	flags, args := rustTestArgs([]string{"-p", "x", "--test", "kind", "--", "name"})
	if !slices.Equal(flags, []string{"-p", "x", "--test", "kind"}) || !slices.Equal(args, []string{"name"}) {
		t.Errorf("rustTestArgs: %v, %v", flags, args)
	}
}

// The planted proofs and the structural rules are placed, so smoke calls none of them
// unplaced; a change to them, or to clippy.toml, runs lint-planted in targeted.
func TestTheLintFilesArePlaced(t *testing.T) {
	for _, file := range []string{"lint/planted/check.sh", "lint/ast-grep/rust-time.yml", "lint/ast-grep/shell-timeout.yml", "lint/ast-grep-tests/rust-time-test.yml", "lint/ast-grep/README.md"} {
		p := choose(Smoke, file)
		if slices.ContainsFunc(p.Said, func(s string) bool { return strings.HasPrefix(s, "Unplaced") }) {
			t.Errorf("%s is unplaced: %v", file, p.Said)
		}
	}
	for _, file := range []string{"lint/planted/check.sh", "lint/ast-grep/rust-time.yml", "clippy.toml"} {
		has(t, choose(Targeted, file), "make lint-planted")
	}
	hasNot(t, choose(Targeted, "lint/ast-grep/shell-timeout.yml"), "lint-planted")
}

// Forge CI's scope: code is false for documents alone, save the embedded assets and the
// fixtures; mac is false for documents and for Rust crates with no code for macOS alone.
func TestTheCIScope(t *testing.T) {
	crates := append(slices.Clone(testCrates),
		Crate{Name: "sw-client-core", Dir: "clients/core", Lib: true, Deps: []string{"sw-contract"}},
		Crate{Name: "sw-contract", Dir: "core/contract", Lib: true},
		Crate{Name: "sw-provider-apple", Dir: "providers/compute/apple", Lib: true})
	crates = slices.DeleteFunc(crates, func(c Crate) bool { return c.Name == "sw-client-core" && c.Deps == nil })
	for _, c := range []struct {
		changed   []string
		code, mac bool
	}{
		{nil, false, false},
		{[]string{"docs/somewhere-development-reference.md", "core/driver/README.md"}, false, false},
		{[]string{"clients/core/README.md"}, false, false},
		{[]string{"families/pools/src/reset.rs", "core/kernel/src/lib.rs", "docs/x.md"}, true, false},
		{[]string{"docs/x.md", fixtures + "/scenario-s3.yaml"}, true, true},
		{[]string{"clients/cli/pkg/assets/skills/forge-machines/SKILL.md"}, true, true},
		{[]string{".agents/x.md"}, true, true},
		{[]string{"clients/cli/pkg/kernel/intent.go"}, true, true},
		{[]string{"families/pools/src/reset.rs", "clients/cli/pkg/kernel/intent.go"}, true, true},
		{[]string{"core/contract/src/lib.rs"}, true, true},
		{[]string{"providers/compute/apple/src/lib.rs"}, true, true},
		{[]string{"daemon/swd/src/main.rs"}, true, true},
		{[]string{"clients/core/src/lib.rs"}, true, true},
		{[]string{"contract/openapi.yaml"}, true, true},
		{[]string{".github/workflows/somewhere-ci.yml"}, true, true},
		{[]string{"Cargo.lock"}, true, true},
		{[]string{"tools/scripts/lib/portable.sh"}, true, true},
	} {
		s := ChooseCI(Inputs{Changed: c.changed, Crates: crates, Packages: testPackages})
		if s.Code != c.code || s.Mac != c.mac {
			t.Errorf("%v: code %v, mac %v; want %v, %v (%v)", c.changed, s.Code, s.Mac, c.code, c.mac, s.Why)
		}
	}
}

// macCrates names every crate with code for macOS of its own: a crate whose sources name
// target_os = "macos" is in it or in the client core's closure.
func TestMacCratesNameEveryCrateWithMacCode(t *testing.T) {
	crates := workspaceCrates(t)
	mac := closureOf(crates, []string{"sw-client-core"})
	for _, name := range macCrates {
		mac[name] = true
	}
	macos := regexp.MustCompile(`target_os\s*=\s*"macos"`)
	for _, c := range crates {
		err := filepath.WalkDir(filepath.Join(repositoryRoot(), c.Dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".rs") {
				return err
			}
			text, err := os.ReadFile(path) // #nosec G304 -- a source file of the workspace.
			if err != nil {
				return err
			}
			if macos.Match(text) && !mac[c.Name] {
				t.Errorf("%s names target_os = \"macos\" in %s: add %s to macCrates", c.Name, path, c.Name)
				return fs.SkipAll
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
