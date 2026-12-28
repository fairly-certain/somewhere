package checktier

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A workspace shaped like the real one, small enough to read.
var testCrates = []Crate{
	{Name: "sw-digest", Dir: "core/digest", Lib: true},
	{Name: "sw-store", Dir: "core/store", Lib: true, Deps: []string{"sw-digest"}},
	{Name: "sw-kernel", Dir: "core/kernel", Lib: true, Deps: []string{"sw-digest", "sw-store"}},
	{Name: "sw-core", Dir: "core/driver", Lib: true, Deps: []string{"sw-kernel"}},
	{Name: "sw-family-pools", Dir: "families/pools", Lib: true, Deps: []string{"sw-core", "sw-kernel"}, Features: []string{"planted", "newly-added"}},
	{Name: "sw-scenario", Dir: "testing/scenario", Lib: true, Deps: []string{"sw-kernel"}, Features: []string{"faults"}},
	{Name: "sw-contract-gen", Dir: "core/contract-gen", Deps: []string{"sw-kernel"}},
	{Name: "swd", Dir: "daemon/swd", Lib: true, Deps: []string{"sw-core", "sw-family-pools"}},
	{Name: "sw-client-core", Dir: "clients/core", Lib: true},
	{Name: "sw-harness", Dir: "testing/harness", Lib: true, Deps: []string{"sw-client-core"}},
	{Name: "sw-names", Dir: "core/names", Lib: true},
}

var testPackages = []Package{
	{Path: toolsModule + "/internal/gates", Dir: "tools/internal/gates", Imports: []string{cliModule + "/pkg/kernel"}},
	{Path: cliModule + "/pkg/kernel", Dir: "clients/cli/pkg/kernel"},
	{Path: cliModule + "/pkg/cli", Dir: "clients/cli/pkg/cli", Imports: []string{cliModule + "/pkg/kernel"}},
	{Path: cliModule + "/cmd/somewhere", Dir: "clients/cli/cmd/somewhere", Imports: []string{cliModule + "/pkg/cli"}},
	{Path: toolsModule + "/internal/eval", Dir: "tools/internal/eval"},
	{Path: toolsModule + "/internal/scorecard", Dir: "tools/internal/scorecard"},
	{Path: cliModule + "/pkg/skills/generate", Dir: "clients/cli/pkg/skills/generate"},
	{Path: toolsModule + "/cmd/sw-eval", Dir: "tools/cmd/sw-eval", Imports: []string{cliModule + "/pkg/cli", toolsModule + "/internal/eval"},
		Deps: []string{cliModule + "/pkg/cli", cliModule + "/pkg/kernel", toolsModule + "/internal/eval", toolsModule + "/internal/scorecard", cliModule + "/pkg/skills/generate"}},
	{Path: toolsModule + "/cmd/sw-scorecard", Dir: "tools/cmd/sw-scorecard", Imports: []string{toolsModule + "/internal/scorecard"},
		Deps: []string{toolsModule + "/internal/scorecard"}},
	{Path: cliModule + "/pkg/capability", Dir: "clients/cli/pkg/capability"},
	{Path: cliModule + "/pkg/skills/names", Dir: "clients/cli/pkg/skills/names"},
}

func choose(tier Tier, changed ...string) Plan {
	return Choose(tier, Inputs{Base: "base", Changed: changed, Crates: testCrates, Packages: testPackages, GOOS: "linux",
		Tools: Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true}})
}

func commands(p Plan) []string {
	var out []string
	for _, s := range p.Steps {
		out = append(out, s.Command())
	}
	return out
}

func has(t *testing.T, p Plan, want ...string) {
	t.Helper()
	all := strings.Join(commands(p), "\n")
	for _, w := range want {
		if !strings.Contains(all, w) {
			t.Errorf("the %s plan has no step %q:\n%s", p.Tier, w, all)
		}
	}
}

func hasNot(t *testing.T, p Plan, unwanted ...string) {
	t.Helper()
	all := strings.Join(commands(p), "\n")
	for _, w := range unwanted {
		if strings.Contains(all, w) {
			t.Errorf("the %s plan has a step %q:\n%s", p.Tier, w, all)
		}
	}
}

func said(t *testing.T, p Plan, want string) {
	t.Helper()
	if !slices.ContainsFunc(p.Said, func(s string) bool { return strings.Contains(s, want) }) {
		t.Errorf("the %s plan does not say %q: %v", p.Tier, want, p.Said)
	}
}

// No change: run only the structural rules (skipping Rust and Go compiles when neither
// language changed).
func TestNoChangeOnlyRunsStructuralRules(t *testing.T) {
	for _, tier := range []Tier{Smoke, Targeted} {
		p := choose(tier)
		astGrep := "AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh --cache tools/bin/ast-grep-cache ."
		if tier == Targeted {
			astGrep = "AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh ."
		}
		if got := commands(p); len(got) != 1 || got[0] != astGrep {
			t.Errorf("%s with no change: %v", tier, got)
		}
		if len(p.Suggest) != 0 {
			t.Errorf("%s with no change suggests %v", tier, p.Suggest)
		}
	}
	if got := commands(choose(Check)); len(got) != 0 {
		t.Errorf("check with no change: %v", got)
	}
}

// A family's change: smoke checks, lints and tests it and runs its dependants' unit tests;
// targeted adds its planted feature, the gates and the kill gate's pool scenarios, which it
// prints and does not run.
func TestAChangeToAFamilyReachesItsDependantsTheGatesAndItsKillScenarios(t *testing.T) {
	smoke := choose(Smoke, "families/pools/src/reset.rs")
	has(t, smoke, "cargo fmt --check -p sw-family-pools", "cargo clippy --locked --all-targets -p sw-family-pools -- -D warnings",
		"tools/scripts/rust-test.sh --locked -p sw-family-pools", "tools/scripts/rust-test.sh --locked --lib -p swd")
	hasNot(t, smoke, "sweep", "swd-rust", "live-docker")
	targeted := choose(Targeted, "families/pools/src/reset.rs")
	has(t, targeted, "cargo clippy -p sw-family-pools --features planted", "tools/scripts/rust-test.sh --locked -p sw-family-pools --features planted", "make swd-rust")
	hasNot(t, targeted, "--test sweep", "live-docker-kill")
	if !slices.Contains(targeted.Suggest, "SOMEWHERE_DOCKER_LIVE=1 SOMEWHERE_DOCKER_KILL_ONLY=pool-reset,pool-fill make live-docker-kill") {
		t.Errorf("the kill gate suggestion: %v", targeted.Suggest)
	}
	said(t, targeted, "Sweep: none")
}

// forged's daemon-wiring rows start real daemons: smoke runs them for a change to forged or
// to the harness, and for nothing else; targeted reaches them through swd-rust.
func TestTheWiringRowsRunInSmokeOnlyForForgedOrTheHarness(t *testing.T) {
	rows := "tools/scripts/rust-test.sh --locked --features harness --test harness -p swd"
	for _, file := range []string{"daemon/swd/src/serve.rs", "testing/harness/src/lib.rs"} {
		has(t, choose(Smoke, file), rows)
		has(t, choose(Targeted, file), "make swd-rust")
		hasNot(t, choose(Targeted, file), rows)
	}
	hasNot(t, choose(Smoke, "families/pools/src/reset.rs"), rows)
	hasNot(t, choose(Smoke, "core/kernel/src/journal.rs"), rows)
}

// The kernel reaches every scenario file; a scenario file reaches only itself; the
// machines family reaches S23 alone.
func TestTheSweepRunsTheFilesTheChangeReaches(t *testing.T) {
	has(t, choose(Targeted, "core/kernel/src/journal.rs"), "tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- sweep")
	files := choose(Targeted, fixtures+"/scenario-s17.yaml", fixtures+"/scenario-s3.yaml")
	has(t, files, "--test sweep -p sw-scenario -- --exact sweep_file_s3 sweep_file_s17")
	hasNot(t, files, "sweep_total", "SOMEWHERE_SWEEP_FILES")
	hasNot(t, files, "swd-rust")
	said(t, files, "Sweep: S3, S17")
	for _, s := range files.Steps {
		if strings.Contains(s.Command(), "--test sweep") && s.Group != Last {
			t.Errorf("the sweep runs in %s, not last, beside the other halves: %s", s.Group, s.Command())
		}
	}
}

// A path the map cannot place falls back to the whole sweep and the whole kill gate, and
// says so; workspace files run everything.
func TestAnUnplacedPathFallsBackToTheWholeSweep(t *testing.T) {
	p := choose(Targeted, "somewhere/new.txt")
	has(t, p, "--test sweep -p sw-scenario -- sweep")
	said(t, p, "does not place somewhere/new.txt")
	if !slices.Contains(p.Suggest, "SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill") {
		t.Errorf("the suggestion: %v", p.Suggest)
	}
	w := choose(Targeted, "Cargo.lock")
	has(t, w, "cargo fmt --all --check", "cargo clippy --locked --all-targets --workspace", "tools/scripts/rust-test.sh --locked --workspace", "--test sweep -p sw-scenario -- sweep", "make swd-rust")
}

// A change to a TLA+ model, or to the script that checks them, runs TLC and the statechart
// test in targeted, and does not fall back to the whole sweep.
func TestAModelChangeRunsTLCAndTheStatechartTest(t *testing.T) {
	for _, file := range []string{"spec/OperationFlow.tla", "spec/CoreLifetime.cfg", "tools/scripts/statecharts.sh"} {
		p := choose(Targeted, file)
		has(t, p, "make statecharts", "rust-test.sh --locked -p sw-scenario --test statechart")
		hasNot(t, p, "--test sweep")
		if slices.Contains(p.Suggest, "SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill") {
			t.Errorf("%s suggests the whole kill gate: %v", file, p.Suggest)
		}
	}
}

// Smoke runs TLC and the statechart test for a change to a model or its checker, each once in
// either tier, and neither for any other change.
func TestSmokeRunsTheModelsOnlyWhenTheyChange(t *testing.T) {
	for _, file := range []string{"spec/OperationFlow.tla", "spec/CoreLifetime.cfg", "tools/scripts/statecharts.sh"} {
		for _, tier := range []Tier{Smoke, Targeted} {
			p := choose(tier, file)
			n := 0
			for _, s := range p.Steps {
				switch line := s.Command(); {
				case line == "make statecharts":
					n++
					if s.Group != Last || s.Critical {
						t.Errorf("%s %s: TLC runs in %s, %s", tier, file, s.Group, s.Kind())
					}
				case strings.HasSuffix(line, "rust-test.sh --locked -p sw-scenario --test statechart"):
					n++
					if s.Group != Rust || s.Critical {
						t.Errorf("%s %s: the statechart test runs in %s, %s", tier, file, s.Group, s.Kind())
					}
				}
			}
			if n != 2 {
				t.Errorf("%s %s: %d model steps, want 2: %v", tier, file, n, p.Steps)
			}
		}
	}
	for _, file := range []string{"spec/README.md", "tools/scripts/rust-test.sh", "core/kernel/src/lease.rs"} {
		hasNot(t, choose(Smoke, file), "make statecharts", "--test statechart")
	}
}

// Makefile and the files it includes from tools/mk are placed alike: neither falls back to
// the whole sweep.
func TestTheMakeFilesArePlacedAlike(t *testing.T) {
	for _, file := range []string{"Makefile", "tools/mk/rust.mk"} {
		if r, ok := ruleFor(file); !ok || r.name != "Makefile, its included files and the scripts" {
			t.Errorf("%s is placed by %q, %v", file, r.name, ok)
		}
		p := choose(Targeted, file)
		hasNot(t, p, "--test sweep")
		if slices.Contains(p.Suggest, "SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill") {
			t.Errorf("%s suggests the whole kill gate: %v", file, p.Suggest)
		}
	}
}

// Go: the changed packages and their direct importers in smoke, their transitive importers in
// targeted (or every package when go.mod/go.sum or an unplaced module file changes); a gates file
// adds the gates and, for the kill driver, the whole kill gate.
func TestAGoChangeTestsItsImportersAndAGatesChangeRunsTheGates(t *testing.T) {
	smoke := choose(Smoke, "clients/cli/pkg/kernel/intent.go")
	has(t, smoke, "(cd clients/cli && go vet ./pkg/kernel)", "(cd clients/cli && go test ./pkg/kernel ./pkg/cli)", "(cd tools && go test ./internal/gates)", "golangci-lint@v2 run --config ../../.golangci.yml ./pkg/kernel)")
	// cmd/somewhere imports pkg/cli, not the kernel: an importer's importer is targeted's.
	hasNot(t, smoke, "go test ./...", "./cmd/somewhere", "cargo check")
	gates := choose(Targeted, "tools/internal/gates/docker_kill_test.go")
	has(t, gates, "(cd tools && go test ./internal/gates)", "SOMEWHERE_HARNESS_PROFILE=dev make swd-rust")
	hasNot(t, gates, "go test ./...)", "cargo check")
	if !slices.Contains(gates.Suggest, "SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill") {
		t.Errorf("a kill driver change suggests %v", gates.Suggest)
	}
	// swd-rust runs the evaluation's harness tests, which run internal/eval's tasks.
	for _, file := range []string{"tools/cmd/sw-eval/harness.go", "tools/internal/eval/tasks/machine-sleep-lost-answer.yaml"} {
		has(t, choose(Targeted, file), "SOMEWHERE_HARNESS_PROFILE=dev make swd-rust")
	}
	if mod := choose(Smoke, "clients/cli/go.mod"); !slices.Contains(commands(mod), "(cd clients/cli && go test ./...)") {
		t.Errorf("a go.mod change: %v", commands(mod))
	}
}

// Documents: spelling in smoke, links and spelling in targeted, and nothing of the crates.
func TestADocumentsChangeChecksSpellingAndLinks(t *testing.T) {
	smoke := choose(Smoke, "docs/somewhere-development-reference.md")
	has(t, smoke, "typos@1 --format brief --force-exclude docs/somewhere-development-reference.md")
	hasNot(t, smoke, "rust-test.sh", "go test")
	targeted := choose(Targeted, "docs/somewhere-development-reference.md", "core/driver/README.md")
	has(t, targeted, "make doc-links", "make spellcheck")
	hasNot(t, targeted, "rust-test.sh", "swd-rust", "sweep")
}

// A crate with no library has no unit tests for --lib to run, and the plan says so.
func TestADependantWithNoLibraryIsNamed(t *testing.T) {
	p := choose(Smoke, "core/kernel/src/lib.rs")
	hasNot(t, p, "--lib -p sw-contract-gen")
	said(t, p, "dependants with no library, so no unit tests in smoke: sw-contract-gen")
}

// The scorecard lines a change can move without a load-sensitive run: a crate forged builds
// from reaches the scripted evaluation and the descriptor counts; a Go package reaches each by
// the import graph, so the kernel client and an evaluation task reach the evaluation alone,
// and the skills generator and the scorecard reach both. Each run starts its file afresh
// and checks it without --complete. Smoke measures neither, and a change that reaches
// neither adds no step and says so.
func TestTargetedMeasuresTheScorecardLinesTheChangeReaches(t *testing.T) {
	const start = "rm -f " + scorecardFile
	const evalStep = "make eval-quick SCORECARD=" + scorecardFile
	const descriptorStep = "make descriptor-counts SCORECARD=" + scorecardFile
	const checkStep = "make scorecard-check SCORECARD=" + scorecardFile
	family := choose(Targeted, "families/pools/src/reset.rs")
	has(t, family, start, evalStep, descriptorStep, checkStep)
	said(t, family, "eval-quick, which sw-family-pools reach")
	if got := commands(family); got[len(got)-1] != checkStep || slices.Index(got, start) > slices.Index(got, evalStep) {
		t.Errorf("the scorecard file must start before the measures and be checked last: %v", got)
	}
	hasNot(t, family, "--complete", "p7-quick")
	hasNot(t, choose(Smoke, "families/pools/src/reset.rs"), "eval-quick", "descriptor-counts", "scorecard-check")

	task := choose(Targeted, "tools/internal/eval/tasks/machine-start-failure.yaml")
	has(t, task, evalStep, checkStep)
	hasNot(t, task, descriptorStep)
	said(t, task, "eval-quick, which tools/internal/eval reach")

	// forge-eval builds from the kernel client, so a change to it moves the evaluation.
	kernel := choose(Targeted, "clients/cli/pkg/kernel/intent.go")
	has(t, kernel, evalStep, checkStep)
	hasNot(t, kernel, descriptorStep)
	said(t, kernel, "eval-quick, which clients/cli/pkg/kernel reach")

	for _, both := range []string{"tools/internal/scorecard/record.go", "tools/testdata/scorecard/thresholds.json"} {
		has(t, choose(Targeted, both), evalStep, descriptorStep, checkStep)
	}

	generator := choose(Targeted, "clients/cli/pkg/skills/generate/generate.go")
	has(t, generator, evalStep, descriptorStep, checkStep)
	said(t, generator, "the descriptor counts, which clients/cli/pkg/skills/generate reach")

	for _, unrelated := range []string{"docs/somewhere-development-reference.md", "clients/core/src/lib.rs", "clients/cli/cmd/somewhere/main.go"} {
		p := choose(Targeted, unrelated)
		hasNot(t, p, "eval-quick", "descriptor-counts", "scorecard-check")
		said(t, p, "Scorecard: none")
	}
}

// A change to a register's entry, template or index runs make registers-lint in smoke,
// and so in targeted; another document in the folder does not.
func TestARegisterChangeRunsTheRegistersLint(t *testing.T) {
	const step = "make registers-lint"
	for _, file := range []string{
		registers + "/findings/F192.md", registers + "/findings/index.tmpl.md",
		registers + "/implementation-log/2026-11-17-1432-k4.md", registers + "/findings.md", registers + "/implementation-log.md",
	} {
		for _, tier := range []Tier{Smoke, Targeted} {
			p := choose(tier, file)
			has(t, p, step)
			said(t, p, "Registers: 1 files of the findings or the implementation log changed")
		}
	}
	hasNot(t, choose(Smoke, registers+"/delivery.md", "docs/findings.md", registers+"/findings.md.bak"), step)
}

// Every workspace member has an entry in the map, so a new crate is placed when it is added.
func TestEveryWorkspaceMemberIsPlaced(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	manifest, err := os.ReadFile(filepath.Join(root, "Cargo.toml"))
	if err != nil {
		t.Fatal(err)
	}
	members := regexp.MustCompile(`(?s)members = \[(.*?)\]`).FindSubmatch(manifest)
	if members == nil {
		t.Fatal("Cargo.toml lists no members")
	}
	name := regexp.MustCompile(`(?m)^name = "([^"]+)"`)
	count := 0
	for _, dir := range regexp.MustCompile(`"([^"]+)"`).FindAllSubmatch(members[1], -1) {
		text, err := os.ReadFile(filepath.Join(root, string(dir[1]), "Cargo.toml")) // #nosec G304 -- a member's manifest.
		if err != nil {
			t.Fatal(err)
		}
		crate := name.FindSubmatch(text)
		if crate == nil {
			t.Fatalf("%s/Cargo.toml names no package", dir[1])
		}
		count++
		if _, ok := crateTargets[string(crate[1])]; !ok {
			t.Errorf("%s (%s) has no entry in crateTargets: place it, even with an empty entry", crate[1], dir[1])
		}
	}
	if count != len(crateTargets) {
		t.Errorf("the workspace has %d members and crateTargets %d entries: remove the entries of crates that are gone", count, len(crateTargets))
	}
	for crate, target := range crateTargets {
		for _, s := range target.Sweep {
			if _, err := os.Stat(filepath.Join(root, fixtures, "scenario-"+strings.ToLower(s)+".yaml")); s != All && err != nil {
				t.Errorf("%s sweeps %s, which no scenario file holds", crate, s)
			}
		}
		for _, k := range target.Kill {
			if k != All && !slices.Contains(KillScenarios, k) {
				t.Errorf("%s names the kill scenario %s, which the gate does not have", crate, k)
			}
		}
	}
}

// Every change runs the structural rules, and the plan says why: smoke with the cache of the
// files that passed, targeted over every file.
func TestSmokeRunsTheStructuralRulesOnEveryChange(t *testing.T) {
	for _, changed := range [][]string{nil, {"docs/somewhere-development-reference.md"}, {"tools/scripts/install.sh"}, {"lint/ast-grep/shell-timeout.yml"}} {
		p := choose(Smoke, changed...)
		has(t, p, "AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh --cache tools/bin/ast-grep-cache .")
		said(t, p, "ast-grep: the rules under lint/ast-grep over the whole tree, on every change; a tracked file that passed")
		p = choose(Targeted, changed...)
		has(t, p, "AST_GREP_VERSION=0.51.1 tools/scripts/ast-grep.sh .")
		hasNot(t, p, "--cache")
		said(t, p, "ast-grep: the rules under lint/ast-grep over every file of the tree, on every change")
	}
	// A rule is placed: it does not fall back to the whole sweep.
	rule := choose(Targeted, "lint/ast-grep/shell-timeout.yml", "lint/ast-grep-tests/shell-timeout-test.yml", "sgconfig.yml")
	has(t, rule, "tools/scripts/ast-grep.sh .")
	hasNot(t, rule, "--test sweep")
}

// Targeted lints each declared feature of a changed crate on its own, one added today
// included, and names the features it leaves out with the reason.
func TestTargetedLintsEveryDeclaredFeature(t *testing.T) {
	p := choose(Targeted, "families/pools/src/reset.rs")
	has(t, p, "cargo clippy -p sw-family-pools --features planted --all-targets", "cargo clippy -p sw-family-pools --features newly-added --all-targets")
	hasNot(t, choose(Smoke, "families/pools/src/reset.rs"), "--features newly-added")

	unlintedFeatures["sw-family-pools/newly-added"] = "a reason"
	defer delete(unlintedFeatures, "sw-family-pools/newly-added")
	p = choose(Targeted, "families/pools/src/reset.rs")
	hasNot(t, p, "--features newly-added")
	said(t, p, "Features: not linted: sw-family-pools/newly-added (a reason)")
}

// A Go change in targeted vets every package for the other operating system; a change with
// no Go file does not.
func TestTargetedVetsGoForTheOtherOperatingSystem(t *testing.T) {
	has(t, choose(Targeted, "clients/cli/pkg/kernel/intent.go"), "(cd clients/cli && GOOS=darwin go vet ./...)", "(cd runtime && GOOS=darwin go vet ./...)", "(cd tools && GOOS=darwin go vet ./...)")
	hasNot(t, choose(Smoke, "clients/cli/pkg/kernel/intent.go"), "GOOS=darwin")
	hasNot(t, choose(Targeted, "families/pools/src/reset.rs"), "GOOS=")
	mac := Choose(Targeted, Inputs{Base: "base", Changed: []string{"clients/cli/pkg/kernel/intent.go"}, Packages: testPackages, GOOS: "darwin"})
	has(t, mac, "(cd clients/cli && GOOS=linux go vet ./...)", "(cd runtime && GOOS=linux go vet ./...)", "(cd tools && GOOS=linux go vet ./...)")
}

// A whole sweep is held to its floor in targeted as rust-sweep holds it: a fresh reports
// folder, the file tests writing to it, and sweep_total reading it, one chain in last, in that
// order. A partial sweep runs neither the folder nor the total.
func TestAWholeSweepRunsItsTotalAfterTheFileTests(t *testing.T) {
	p := choose(Targeted, "core/kernel/src/journal.rs")
	var chain []string
	for _, s := range p.Steps {
		if s.Chain != sweepChain {
			continue
		}
		if s.Group != Last {
			t.Errorf("%s runs in %s, not last", s.Command(), s.Group)
		}
		chain = append(chain, s.Command())
	}
	want := []string{
		"rm -rf " + SweepReports,
		"SOMEWHERE_SWEEP_REPORTS=" + SweepReports + " NEXTEST_PROFILE=targeted tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- sweep",
		"SOMEWHERE_SWEEP_REPORTS=" + SweepReports + " NEXTEST_PROFILE=targeted tools/scripts/rust-test.sh --locked --features faults --test sweep -p sw-scenario -- --ignored --exact sweep_total",
	}
	if !slices.Equal(chain, want) {
		t.Errorf("the sweep's chain:\n%s\nwant\n%s", strings.Join(chain, "\n"), strings.Join(want, "\n"))
	}
	said(t, p, "then sweep_total")
	files := choose(Targeted, fixtures+"/scenario-s3.yaml")
	hasNot(t, files, "sweep_total", "SOMEWHERE_SWEEP_REPORTS", "rm -rf")
}

// Each Rust test run carries the tier's nextest profile, and no other step does.
func TestRustTestRunsSelectTheTiersNextestProfile(t *testing.T) {
	for _, tier := range []Tier{Smoke, Targeted} {
		p := choose(tier, "families/pools/src/lib.rs")
		runs := 0
		for _, s := range p.Steps {
			profile := slices.Contains(s.Env, "NEXTEST_PROFILE="+string(tier))
			test := strings.Contains(s.Command(), "tools/scripts/rust-test.sh")
			if test != profile {
				t.Errorf("%s: %s: a Rust test run %t, with the profile %t", tier, s.Command(), test, profile)
			}
			if test {
				runs++
			}
		}
		if runs == 0 {
			t.Errorf("%s runs no Rust test", tier)
		}
	}
}

// The test runner's configuration reaches every crate's tests and the whole sweep, and names no
// live gate; the ignore list reaches nothing. Neither is unplaced.
func TestTheTestRunnersConfigurationAndTheIgnoreListArePlaced(t *testing.T) {
	p := choose(Targeted, ".config/nextest.toml")
	has(t, p, "tools/scripts/rust-test.sh --locked --workspace", "-- --ignored --exact sweep_total")
	if len(p.Suggest) != 0 {
		t.Errorf("the configuration names live gates: %v", p.Suggest)
	}
	g := choose(Targeted, ".gitignore")
	hasNot(t, g, "rust-test.sh", "sweep", "swd-rust")
	if len(g.Suggest) != 0 {
		t.Errorf("the ignore list names live gates: %v", g.Suggest)
	}
	both := choose(Targeted, ".config/nextest.toml", "Cargo.toml")
	runs := 0
	for _, s := range both.Steps {
		if strings.HasSuffix(s.Command(), "tools/scripts/rust-test.sh --locked --workspace") {
			runs++
		}
	}
	if runs != 1 {
		t.Errorf("the configuration and a workspace file run every crate's tests %d times, not once", runs)
	}
	for _, q := range []Plan{p, g} {
		for _, line := range q.Said {
			if strings.Contains(line, "Unplaced") {
				t.Errorf("%s", line)
			}
		}
	}
}

// targeted runs names-check when a change reaches forged's registry, a crate forged builds
// from or a workspace file, or touches the generated capability names or their generator; a
// hand edit of any generated file is such a change. Smoke never runs it, and a change that
// reaches neither does not.
func TestTargetedChecksTheNamesWhenTheRegistryCanChange(t *testing.T) {
	for _, file := range []string{
		"families/pools/src/lib.rs", "daemon/swd/src/main.rs", "core/kernel/src/registry.rs", "Cargo.toml",
		"core/names/src/generated.rs", "clients/cli/pkg/capability/names.gen.go", "clients/cli/pkg/skills/names/names.go",
		"clients/cli/pkg/skills/generate/catalogue.yaml",
	} {
		has(t, choose(Targeted, file), "make names-check")
		hasNot(t, choose(Smoke, file), "names-check")
		said(t, choose(Targeted, file), "Names: make names-check")
	}
	said(t, choose(Targeted, "families/pools/src/lib.rs"), "since sw-family-pools reach forged's registry")
	said(t, choose(Targeted, namesCatalogue), "since "+namesCatalogue+" reach forged's registry")
	for _, unrelated := range []string{"clients/core/src/lib.rs", "testing/scenario/src/world.rs", "tools/internal/gates/pair.go",
		"docs/somewhere-development-reference.md"} {
		hasNot(t, choose(Targeted, unrelated), "names-check")
	}
}

// forge-checks reads the Go packages only for a change with a path under a Go module: for any other
// path the plans, smoke's, targeted's and CI's, are the same with the packages and without.
func TestOnlyACliPathNeedsTheGoPackages(t *testing.T) {
	outside := []string{
		"docs/somewhere-development-reference.md", "families/pools/src/reset.rs", "core/kernel/src/kernel.rs",
		"core/kernel/tests/fixtures/scenario-s3.yaml", "Cargo.lock", "Cargo.toml", ".cargo/config.toml",
		"lint/ast-grep/shell-timeout.yml", "lint/planted/check.sh", "sgconfig.yml", ".github/workflows/ci.yml",
		"spec/kernel.tla", "contract/forge.yaml", "core/names/src/generated.rs",
		"README.md", "unplaced/file.txt", "docs/proposals/forge/core-platform/findings/F36.md",
	}
	cases := [][]string{nil, outside}
	for _, file := range outside {
		cases = append(cases, []string{file})
	}
	for _, changed := range cases {
		if NeedsPackages(changed) {
			t.Fatalf("%v needs the Go packages", changed)
		}
		for _, tier := range []Tier{Smoke, Targeted} {
			in := Inputs{Base: "base", Changed: changed, Crates: testCrates, Packages: testPackages, GOOS: "linux",
				Tools: Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true}}
			with := Choose(tier, in)
			withCI := ChooseCI(in)
			in.Packages = nil
			if without := Choose(tier, in); !reflect.DeepEqual(with, without) {
				t.Errorf("%s for %v: the plan differs without the packages:\n%+v\n%+v", tier, changed, with, without)
			}
			if withoutCI := ChooseCI(in); !reflect.DeepEqual(withCI, withoutCI) {
				t.Errorf("CI for %v: the scope differs without the packages: %+v, %+v", changed, withCI, withoutCI)
			}
		}
	}
	for _, changed := range [][]string{{"clients/cli/pkg/kernel/kernel.go"}, {"docs/a.md", "clients/cli/go.mod"}, {"tools/testdata/scorecard/thresholds.json"}} {
		if !NeedsPackages(changed) {
			t.Errorf("%v does not need the Go packages", changed)
		}
	}
	// The comparison can see the packages: a change to a Go package plans differently without.
	in := Inputs{Base: "base", Changed: []string{"clients/cli/pkg/capability/capability.go"}, Crates: testCrates, Packages: testPackages, GOOS: "linux"}
	with := Choose(Smoke, in)
	in.Packages = nil
	if reflect.DeepEqual(with, Choose(Smoke, in)) {
		t.Error("a Go package's change plans the same without the packages")
	}
}

// A change to the scorecard's data files or to a finding runs the tests that read them in
// smoke, though they are in no package: TestTheRepositoryKnownFailuresHold fails a list whose
// finding was closed, and the thresholds tests a limit no metric writes.
func TestADataFileRunsItsReadersTests(t *testing.T) {
	for _, c := range []struct {
		file string
		want string
	}{
		{"tools/testdata/scorecard/known-failures.json", "(cd tools && go test ./cmd/sw-dev-loop ./cmd/sw-scorecard ./internal/scorecard)"},
		{"tools/testdata/scorecard/thresholds.json", "(cd tools && go test ./cmd/sw-dev-loop ./cmd/sw-scorecard ./internal/scorecard)"},
		{"docs/proposals/forge/core-platform/findings/F36.md", "(cd tools && go test ./internal/scorecard)"},
	} {
		for _, tier := range []Tier{Smoke, Targeted} {
			p := choose(tier, c.file)
			has(t, p, c.want)
			said(t, p, "Go: data files whose readers' tests run")
		}
	}
	// A reader already tested as a changed package is not run twice.
	p := choose(Smoke, "tools/testdata/scorecard/known-failures.json", "tools/internal/scorecard/known.go")
	tests := slices.DeleteFunc(commands(p), func(c string) bool { return !strings.Contains(c, "go test ") })
	if n := strings.Count(strings.Join(tests, "\n"), "./internal/scorecard"); n != 1 {
		t.Errorf("internal/scorecard is tested %d times: %v", n, tests)
	}
	hasNot(t, choose(Smoke, "docs/proposals/forge/core-platform/other.md"), "go test")
}

// Check is the inner-loop tier: compiles and tests only the changed crate or package, with no
// ast-grep, lint, spelling or reverse-dep work.
func TestCheckTierRunsOnlyChangedCrateOrPackage(t *testing.T) {
	r := choose(Check, "families/pools/src/reset.rs")
	has(t, r, "cargo check --locked --all-targets -p sw-family-pools", "tools/scripts/rust-test.sh --locked -p sw-family-pools")
	hasNot(t, r, "ast-grep", "typos", "clippy", "cargo fmt", "go build", "-p swd")

	g := choose(Check, "clients/cli/pkg/kernel/intent.go")
	has(t, g, "(cd clients/cli && go test ./pkg/kernel)")
	hasNot(t, g, "ast-grep", "typos", "golangci-lint", "go vet", "cargo check", "./pkg/cli")
}

// Smoke compiles only the language changed, and for Rust checks changed crates with
// --all-targets and their transitive reverse dependants with --lib --bins.
func TestSmokeCompilesOnlyChangedLanguageAndReverseDeps(t *testing.T) {
	r := choose(Smoke, "families/pools/src/reset.rs")
	has(t, r, "cargo check --locked --all-targets -p sw-family-pools", "cargo check --locked --lib --bins -p swd")
	hasNot(t, r, "cargo check --workspace", "go build")

	docs := choose(Smoke, "docs/somewhere-development-reference.md")
	hasNot(t, docs, "cargo check", "go build")
}

// Targeted uses SOMEWHERE_HARNESS_PROFILE=dev for swd-rust and scopes Go gates via
// SOMEWHERE_GATES_RUN when every gate-triggering crate has a narrow gate scope; touching a core
// crate falls back to all gates.
func TestTargetedScopesForgedRustBySubsystem(t *testing.T) {
	pools := choose(Targeted, "families/pools/src/reset.rs")
	has(t, pools, "SOMEWHERE_HARNESS_PROFILE=dev", "SOMEWHERE_GATES_RUN='^TestForgedRustOptimisedBinary|^TestForgeDaemonStatus'", "make swd-rust")

	both := choose(Targeted, "families/pools/src/reset.rs", "core/kernel/src/kernel.rs")
	has(t, both, "SOMEWHERE_HARNESS_PROFILE=dev make swd-rust")
	hasNot(t, both, "SOMEWHERE_GATES_RUN=")
}

// Every regex in crateTargets[*].GatesRun compiles and matches at least one real Test function
// in tools/internal/gates/*_test.go so a renamed gate test never silently narrows a run to empty.
func TestEveryGatesRunPatternMatchesARealGateTest(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(repositoryRoot(), "tools", "internal", "gates", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	testFunc := regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
	var names []string
	for _, f := range files {
		data, rerr := os.ReadFile(f) // #nosec G304 -- repo gate test file.
		if rerr != nil {
			t.Fatal(rerr)
		}
		for _, m := range testFunc.FindAllSubmatch(data, -1) {
			names = append(names, string(m[1]))
		}
	}
	if len(names) == 0 {
		t.Fatal("found no Test functions in tools/internal/gates")
	}
	for crate, target := range crateTargets {
		for _, pat := range target.GatesRun {
			if pat == All {
				continue
			}
			re, cerr := regexp.Compile(pat)
			if cerr != nil {
				t.Errorf("%s: GatesRun pattern %q does not compile: %v", crate, pat, cerr)
				continue
			}
			if !slices.ContainsFunc(names, func(n string) bool { return re.MatchString(n) }) {
				t.Errorf("%s: GatesRun pattern %q matches no Test in tools/internal/gates", crate, pat)
			}
		}
	}
}

func TestTypeScriptChangesArePlacedAndRunBunTest(t *testing.T) {
	in := Inputs{
		Base:    "origin/main",
		Changed: []string{"blueprints/starter.env.ts", "providers/compute/boat/src/provider.ts"},
		Exists:  func(string) bool { return true },
		GOOS:    "linux",
		Tools:   Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true, Bun: "bun"},
	}
	plan := Choose(Smoke, in)
	for _, line := range plan.Said {
		if strings.HasPrefix(line, "Unplaced:") {
			t.Fatalf("TypeScript files should be placed, got: %s", line)
		}
	}
	installIdx, testIdx := -1, -1
	for i, s := range plan.Steps {
		if slices.Equal(s.Args, []string{"bun", "install", "--frozen-lockfile", "--offline"}) {
			installIdx = i
			if s.Group != First || s.Chain != typescriptChain {
				t.Errorf("bun install step group=%s chain=%q, want First/%q", s.Group, s.Chain, typescriptChain)
			}
		}
		if len(s.Args) >= 2 && s.Args[0] == "bun" && s.Args[1] == "test" {
			testIdx = i
			if s.Group != First || s.Chain != typescriptChain {
				t.Errorf("bun test step group=%s chain=%q, want First/%q", s.Group, s.Chain, typescriptChain)
			}
			for _, want := range []string{"providers/compute/boat/test", "sdk/ts/alchemy/test"} {
				if !slices.Contains(s.Args[2:], want) {
					t.Errorf("bun test step missing %q: %v", want, s.Args)
				}
			}
		}
	}
	if installIdx < 0 || testIdx < 0 || installIdx >= testIdx {
		t.Fatalf("expected bun install before bun test in smoke plan (install=%d, test=%d), got steps: %+v", installIdx, testIdx, plan.Steps)
	}

	// Without bun.lock, bun install is skipped while bun test still runs.
	noLock := in
	noLock.Exists = func(p string) bool { return p != "bun.lock" }
	noLockPlan := Choose(Smoke, noLock)
	hasNot(t, noLockPlan, "bun install --frozen-lockfile --offline")
	has(t, noLockPlan, "bun test --parallel --timeout 15000 providers/compute/boat/test sdk/ts/alchemy/test")

	// Routing for clients/ts/, root package.json / bun.lock, and evals/fixtures/gwr-two-branch/.
	for _, tc := range []struct {
		changed []string
		want    []string
	}{
		{
			changed: []string{"clients/ts/src/index.ts"},
			want:    []string{"clients/ts/test", "sdk/ts/alchemy/test"},
		},
		{
			changed: []string{"package.json"},
			want:    []string{"clients/ts/test", "providers/compute", "providers/ingress", "providers/network", "sdk/ts/alchemy/test", "sdk/ts/provider-sdk/test"},
		},
		{
			changed: []string{"bun.lock"},
			want:    []string{"clients/ts/test", "providers/compute", "providers/ingress", "providers/network", "sdk/ts/alchemy/test", "sdk/ts/provider-sdk/test"},
		},
		{
			changed: []string{"providers/ingress/dns01-wildcard/src/provider.ts"},
			want:    []string{"providers/ingress/dns01-wildcard/test"},
		},
		{
			changed: []string{"evals/fixtures/gwr-two-branch/esm-verify.mjs"},
			want:    []string{"evals/fixtures/gwr-two-branch/test"},
		},
	} {
		p := Choose(Smoke, Inputs{
			Base:    "origin/main",
			Changed: tc.changed,
			Exists:  func(string) bool { return true },
			GOOS:    "linux",
			Tools:   Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true, Bun: "bun"},
		})
		for _, line := range p.Said {
			if strings.HasPrefix(line, "Unplaced:") {
				t.Errorf("%v should be placed, got: %s", tc.changed, line)
			}
		}
		has(t, p, "bun install --frozen-lockfile --offline", "bun test --parallel --timeout 15000 "+strings.Join(tc.want, " "))
	}
}

func TestTypeScriptTypecheckTargetsCoverComputeProvidersClientAndSDKs(t *testing.T) {
	cases := []struct {
		name     string
		changed  []string
		exists   func(string) bool
		wantDirs []string
	}{
		{
			name:     "compute provider TS bundle",
			changed:  []string{"providers/compute/boat/src/provider.ts"},
			exists:   func(p string) bool { return p == "bun.lock" || p == "providers/compute/boat/tsconfig.json" },
			wantDirs: []string{"providers/compute/boat"},
		},
		{
			name:     "compute provider without tsconfig is skipped",
			changed:  []string{"providers/compute/docker/src/socket.rs"},
			exists:   func(p string) bool { return p == "bun.lock" },
			wantDirs: nil,
		},
		{
			name:     "network provider TS bundle",
			changed:  []string{"providers/network/vpn-boat/src/provider.ts"},
			exists:   func(p string) bool { return p == "bun.lock" || p == "providers/network/vpn-boat/tsconfig.json" },
			wantDirs: []string{"providers/network/vpn-boat"},
		},
		{
			name:     "ingress provider TS bundle",
			changed:  []string{"providers/ingress/dns01-wildcard/src/provider.ts"},
			exists:   func(p string) bool { return p == "bun.lock" || p == "providers/ingress/dns01-wildcard/tsconfig.json" },
			wantDirs: []string{"providers/ingress/dns01-wildcard"},
		},
		{
			name:     "clients/ts package",
			changed:  []string{"clients/ts/src/client.ts"},
			exists:   func(p string) bool { return p == "bun.lock" || p == "clients/ts/tsconfig.json" },
			wantDirs: []string{"clients/ts"},
		},
		{
			name:    "sdk/ts packages",
			changed: []string{"sdk/ts/alchemy/src/engine.ts", "sdk/ts/provider-sdk/src/digest.ts"},
			exists: func(p string) bool {
				return p == "bun.lock" || p == "sdk/ts/alchemy/tsconfig.json" || p == "sdk/ts/provider-sdk/tsconfig.json"
			},
			wantDirs: []string{"sdk/ts/alchemy", "sdk/ts/provider-sdk"},
		},
		{
			name:    "nested bridge TS sub-package is typechecked alongside provider",
			changed: []string{"providers/compute/boxlite/bridge/runtime.ts"},
			exists: func(p string) bool {
				return p == "bun.lock" ||
					p == "providers/compute/boxlite/tsconfig.json" ||
					p == "providers/compute/boxlite/bridge/package.json" ||
					p == "providers/compute/boxlite/bridge/tsconfig.json"
			},
			wantDirs: []string{"providers/compute/boxlite", "providers/compute/boxlite/bridge"},
		},
		{
			name:    "TS package missing tsconfig is not silently skipped",
			changed: []string{"providers/compute/newprov/src/provider.ts"},
			exists: func(p string) bool {
				return p == "bun.lock" || p == "providers/compute/newprov/package.json"
			},
			wantDirs: []string{"providers/compute/newprov"},
		},
		{
			name:    "nested bridge with package.json missing tsconfig is not silently skipped",
			changed: []string{"providers/compute/newprov/bridge/server.ts"},
			exists: func(p string) bool {
				return p == "bun.lock" ||
					p == "providers/compute/newprov/tsconfig.json" ||
					p == "providers/compute/newprov/bridge/package.json"
			},
			wantDirs: []string{"providers/compute/newprov", "providers/compute/newprov/bridge"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tsTypecheckTargets(tc.changed, tc.exists)
			if !slices.Equal(got, tc.wantDirs) {
				t.Fatalf("tsTypecheckTargets(%v) = %v, want %v", tc.changed, got, tc.wantDirs)
			}

			plan := Choose(Smoke, Inputs{
				Base:    "origin/main",
				Changed: tc.changed,
				Exists:  tc.exists,
				GOOS:    "linux",
				Tools:   Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true, Bun: "bun"},
			})
			var tscDirs []string
			for _, s := range plan.Steps {
				if slices.Equal(s.Args, []string{"bun", "x", "tsc", "--noEmit"}) {
					if s.Group != First || s.Chain != typescriptChain {
						t.Errorf("tsc step for %s has group=%s chain=%q, want First/%q", s.Dir, s.Group, s.Chain, typescriptChain)
					}
					tscDirs = append(tscDirs, s.Dir)
				}
			}
			if !slices.Equal(tscDirs, tc.wantDirs) {
				t.Errorf("scheduled tsc dirs = %v, want %v (steps: %v)", tscDirs, tc.wantDirs, commands(plan))
			}
		})
	}
}

func TestGuestImagesArePlacedByImageLint(t *testing.T) {
	p := choose(Targeted, "guest/images/apple-base/Containerfile")
	has(t, p, "make image-lint")
	hasNot(t, p, "--test sweep")
	for _, line := range p.Said {
		if strings.HasPrefix(line, "Unplaced:") {
			t.Fatalf("guest/images/ should be placed, got: %s", line)
		}
	}
}

func TestWorkloadsArePlaced(t *testing.T) {
	p := choose(Targeted, "workloads/acme/vpn/rules.yaml", "workloads/acme/tools/scanner/install.py", ".somewhere/workloads.yaml")
	hasNot(t, p, "--test sweep")
	for _, line := range p.Said {
		if strings.HasPrefix(line, "Unplaced:") {
			t.Fatalf("workloads/ and .somewhere/ should be placed, got: %s", line)
		}
	}
}

// Contract, extensions, client-core, and contract/ fixture changes trigger make compat-check
// in targeted, whereas unrelated docs changes do not.
func TestTargetedRunsCompatCheckForContractAndCompatChanges(t *testing.T) {
	crates := append(slices.Clone(testCrates),
		Crate{Name: "sw-contract", Dir: "core/contract", Lib: true},
		Crate{Name: "sw-extensions", Dir: "daemon/extensions", Lib: true, Deps: []string{"sw-contract"}},
	)
	for _, changed := range []string{
		"core/contract/src/lib.rs",
		"daemon/extensions/src/manifest.rs",
		"clients/core/src/compat.rs",
		"contract/compat/index.json",
		"contract/openapi.yaml",
	} {
		p := Choose(Targeted, Inputs{
			Base:     "base",
			Changed:  []string{changed},
			Crates:   crates,
			Packages: testPackages,
			GOOS:     "linux",
			Tools:    Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true},
		})
		has(t, p, "make compat-check")
		hasNot(t, choose(Smoke, changed), "compat-check")
	}

	// Non-contract docs edits must not pull in compat-check.
	for _, unrelated := range []string{"docs/somewhere-development-reference.md", "docs/contributing/gates.md"} {
		hasNot(t, choose(Targeted, unrelated), "compat-check")
	}
}

// A change to a crate the bundle conformance matrix exercises runs sw-conform's
// bundle_conformance_matrix in targeted, once however many reach it; a change to sw-conform
// runs it with the crate's own tests; smoke and unrelated changes never run it
// (bundle-role-call-resilience-plan.md, Phase 7).
func TestTargetedRunsTheBundleConformanceMatrix(t *testing.T) {
	crates := append(slices.Clone(testCrates),
		Crate{Name: "sw-contract", Dir: "core/contract", Lib: true},
		Crate{Name: "sw-bundle", Dir: "daemon/bundle", Lib: true},
		Crate{Name: "sw-extensions", Dir: "daemon/extensions", Lib: true, Deps: []string{"sw-contract", "sw-bundle"}},
		Crate{Name: "sw-conformance", Dir: "testing/conformance", Lib: true},
		Crate{Name: "sw-conform", Dir: "testing/conform", Deps: []string{"sw-conformance", "sw-extensions", "sw-bundle"}},
	)
	plan := func(tier Tier, changed ...string) Plan {
		return Choose(tier, Inputs{Base: "base", Changed: changed, Crates: crates, Packages: testPackages, GOOS: "linux",
			Tools: Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true}})
	}
	const matrix = "tools/scripts/rust-test.sh --locked -p sw-conform --test bundle_conformance_matrix"
	runs := func(p Plan) int {
		n := 0
		for _, cmd := range commands(p) {
			if strings.HasSuffix(cmd, matrix) {
				n++
			}
		}
		return n
	}
	for _, changed := range []string{
		"daemon/bundle/src/lib.rs",
		"daemon/extensions/src/roles/kinds.rs",
		"daemon/extensions/src/manifest.rs",
		"daemon/extensions/tests/security.rs",
		"daemon/swd/src/main.rs",
		"testing/conformance/src/bundle_matrix.rs",
	} {
		if n := runs(plan(Targeted, changed)); n != 1 {
			t.Errorf("targeted for %s runs the bundle conformance matrix %d times, want once: %q", changed, n, commands(plan(Targeted, changed)))
		}
		hasNot(t, plan(Smoke, changed), "bundle_conformance_matrix")
	}
	if n := runs(plan(Targeted, "daemon/bundle/src/lib.rs", "daemon/extensions/src/roles/kinds.rs", "testing/conformance/src/bundle_matrix.rs")); n != 1 {
		t.Errorf("three crates reaching the matrix run it %d times, want once", n)
	}
	// sw-conform's own tests hold the matrix: no second run.
	own := plan(Targeted, "testing/conform/tests/bundle_conformance_matrix.rs")
	has(t, own, "tools/scripts/rust-test.sh --locked -p sw-conform")
	if n := runs(own); n != 0 {
		t.Errorf("a change to sw-conform runs the matrix on its own %d times besides the crate's tests, want 0", n)
	}
	for _, unrelated := range []string{"core/digest/src/lib.rs", "docs/contributing/gates.md", "families/pools/src/lib.rs"} {
		hasNot(t, plan(Targeted, unrelated), "bundle_conformance_matrix")
	}
}

func TestSmokeOmitsLibFlagForBinOnlyReverseDependants(t *testing.T) {
	crates := []Crate{
		{Name: "sw-conformance", Dir: "testing/conformance", Lib: true},
		{Name: "sw-conform", Dir: "testing/conform", Lib: false, Deps: []string{"sw-conformance"}},
	}
	p := Choose(Smoke, Inputs{
		Base:    "base",
		Changed: []string{"testing/conformance/src/dogfood.rs"},
		Crates:  crates,
		GOOS:    "linux",
		Tools:   Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true},
	})
	has(t, p, "cargo check --locked --bins -p sw-conform")
	hasNot(t, p, "--lib --bins -p sw-conform")
}

// Changing a shell script under tools/scripts/ or its paired <stem>_test.sh schedules the
// existing <stem>_test.sh in First, deduplicated with ast-grep_test.sh and runtime-d-install_test.sh.
func TestSmokeAndTargetedRunPairedShellTests(t *testing.T) {
	existingFiles := map[string]bool{
		"tools/scripts/git-hooks/pre-commit.sh":      true,
		"tools/scripts/git-hooks/pre-commit_test.sh": true,
		"tools/scripts/git-hooks/pre-push.sh":        true,
		"tools/scripts/git-hooks/pre-push_test.sh":   true,
		"tools/scripts/remote-dev.sh":                true,
		"tools/scripts/remote-dev_test.sh":           true,
		"tools/scripts/lib/remote-auto.sh":           true,
		"tools/scripts/lib/remote-auto_test.sh":      true,
		"tools/scripts/lib/portable.sh":              true,
		"tools/scripts/lib/portable_test.sh":         true,
		"tools/scripts/rust-test.sh":                 true,
		"tools/scripts/rust-test_test.sh":            true,
		"tools/scripts/install.sh":                   true,
		"tools/scripts/install_test.sh":              true,
		"tools/scripts/ast-grep.sh":                  true,
		"tools/scripts/ast-grep_test.sh":             true,
		"tools/scripts/runtime-d-install.sh":         true,
		"tools/scripts/runtime-d-install_test.sh":    true,
		"tools/scripts/nextest.sh":                   true,
	}
	planFor := func(tier Tier, changed ...string) Plan {
		return Choose(tier, Inputs{
			Base:     "base",
			Changed:  changed,
			Crates:   testCrates,
			Packages: testPackages,
			Exists:   func(p string) bool { return existingFiles[p] },
			GOOS:     "linux",
			Tools:    Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true},
		})
	}

	for _, tier := range []Tier{Smoke, Targeted} {
		// Editing a script schedules its paired _test.sh in First.
		p := planFor(tier, "tools/scripts/git-hooks/pre-commit.sh", "tools/scripts/remote-dev.sh", "tools/scripts/lib/remote-auto.sh", "tools/scripts/nextest.sh")
		for _, wantTest := range []string{
			"tools/scripts/git-hooks/pre-commit_test.sh",
			"tools/scripts/lib/remote-auto_test.sh",
			"tools/scripts/remote-dev_test.sh",
		} {
			has(t, p, wantTest)
			found := false
			for _, s := range p.Steps {
				if len(s.Args) == 1 && s.Args[0] == wantTest {
					found = true
					if s.Group != First {
						t.Errorf("%s: %s scheduled in %s, want First", tier, wantTest, s.Group)
					}
				}
			}
			if !found {
				t.Errorf("%s: missing dedicated step for %s", tier, wantTest)
			}
		}
		// A script without a _test.sh is not scheduled.
		hasNot(t, p, "tools/scripts/nextest_test.sh")

		// Editing both the script and its _test.sh schedules it exactly once.
		both := planFor(tier, "tools/scripts/git-hooks/pre-commit.sh", "tools/scripts/git-hooks/pre-commit_test.sh")
		count := 0
		for _, s := range both.Steps {
			if len(s.Args) == 1 && s.Args[0] == "tools/scripts/git-hooks/pre-commit_test.sh" {
				count++
			}
		}
		if count != 1 {
			t.Errorf("%s: pre-commit_test.sh scheduled %d times, want 1", tier, count)
		}

		// ast-grep_test.sh and runtime-d-install_test.sh are deduplicated and still run once.
		dedup := planFor(tier, "tools/scripts/ast-grep.sh", "tools/scripts/ast-grep_test.sh", "tools/scripts/runtime-d-install.sh", "tools/scripts/runtime-d-install_test.sh")
		for _, special := range []string{astGrepTest, runtimeInstallTest} {
			n := 0
			for _, s := range dedup.Steps {
				if len(s.Args) == 1 && s.Args[0] == special {
					n++
				}
			}
			if n != 1 {
				t.Errorf("%s: %s scheduled %d times, want 1", tier, special, n)
			}
		}
	}
}

// Targeted schedules mock conformance (test/conform.ts) for changed TypeScript compute providers
// that have a mock server fixture (test/mock-*.ts) — and all such providers when
// sdk/ts/provider-sdk/ changes — after building sw-conform and sw-broker, while smoke never runs
// test/conform.ts, live-runtime conform harnesses (boxlite, podman) are excluded, and any future
// provider with test/conform.ts but NO test/mock-*.ts is skipped in targeted.
func TestTargetedRunsTSComputeProviderConformNotSmoke(t *testing.T) {
	existingFiles := map[string]bool{
		"bun.lock": true,
		"providers/compute/freestyle/tsconfig.json":              true,
		"providers/compute/freestyle/test/conform.ts":            true,
		"providers/compute/freestyle/test/mock-freestyle.ts":     true,
		"providers/compute/blaxel/test/conform.ts":               true,
		"providers/compute/blaxel/test/mock-blaxel.ts":           true,
		"providers/compute/fly-machines/test/conform.ts":         true,
		"providers/compute/fly-machines/test/mock-fly.ts":        true,
		"providers/compute/fly-sprites/test/conform.ts":          true,
		"providers/compute/fly-sprites/test/mock-fly-sprites.ts": true,
		"providers/compute/acme/test/conform.ts":                 true,
		"providers/compute/acme/test/mock-server.ts":             true,
		"providers/compute/future-live/test/conform.ts":          true,
		"providers/compute/boxlite/test/conform.ts":              true,
		"providers/compute/podman/test/conform.ts":               true,
		"providers/compute/browser-unkernel/tsconfig.json":       true,
		"sdk/ts/provider-sdk/tsconfig.json":                      true,
	}
	dirEntries := map[string][]string{
		"providers/compute": {
			"acme", "blaxel", "boxlite", "browser-unkernel", "fly-machines", "fly-sprites", "freestyle", "future-live", "podman",
		},
		"providers/compute/acme/test":        {"conform.ts", "mock-server.ts"},
		"providers/compute/future-live/test": {"conform.ts", "provider.test.ts"},
	}
	readDir := func(dir string) ([]string, error) {
		names, ok := dirEntries[dir]
		if !ok {
			return nil, os.ErrNotExist
		}
		return names, nil
	}
	planFor := func(tier Tier, bun, cargoTargetDir string, changed ...string) Plan {
		return Choose(tier, Inputs{
			Base:           "origin/main",
			Changed:        changed,
			Exists:         func(p string) bool { return existingFiles[p] },
			ReadDir:        readDir,
			CargoTargetDir: cargoTargetDir,
			GOOS:           "linux",
			Tools:          Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true, Bun: bun},
		})
	}

	// Changing providers/compute/freestyle/src/provider.ts schedules conform.ts in targeted, not smoke.
	smoke := planFor(Smoke, "bun", "", "providers/compute/freestyle/src/provider.ts")
	hasNot(t, smoke, "providers/compute/freestyle/test/conform.ts", "sw-conform")

	targeted := planFor(Targeted, "bun", "", "providers/compute/freestyle/src/provider.ts")
	has(t, targeted,
		"cargo build --locked -p sw-conform -p sw-broker --bins",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/freestyle/test/conform.ts",
	)
	hasNot(t, targeted, "providers/compute/blaxel/test/conform.ts", "providers/compute/boxlite/test/conform.ts")
	if !PlanNeedsRustPreflight(targeted.Steps) {
		t.Errorf("targeted plan building sw-conform must require Rust preflight")
	}

	buildIdx, conformIdx := -1, -1
	for i, s := range targeted.Steps {
		cmd := s.Command()
		if strings.Contains(cmd, "cargo build --locked -p sw-conform -p sw-broker --bins") {
			buildIdx = i
			if s.Group != Last || s.Chain != providerConformChain {
				t.Errorf("sw-conform build step has group=%s chain=%q, want Last/%q", s.Group, s.Chain, providerConformChain)
			}
		}
		if strings.Contains(cmd, "providers/compute/freestyle/test/conform.ts") {
			conformIdx = i
			if s.Group != Last || s.Chain != providerConformChain {
				t.Errorf("freestyle conform step has group=%s chain=%q, want Last/%q", s.Group, s.Chain, providerConformChain)
			}
		}
	}
	if buildIdx < 0 || conformIdx < 0 || buildIdx >= conformIdx {
		t.Fatalf("expected sw-conform build before freestyle/test/conform.ts (build=%d, conform=%d): %v", buildIdx, conformIdx, commands(targeted))
	}

	// Custom CargoTargetDir sets both SOMEWHERE_CONFORM and SOMEWHERE_BROKER under that target dir.
	customTarget := planFor(Targeted, "bun", "/var/cache/cargo-target/", "providers/compute/fly-machines/src/provider.ts")
	has(t, customTarget,
		"cargo build --locked -p sw-conform -p sw-broker --bins",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=/var/cache/cargo-target/debug/sw-conform SOMEWHERE_BROKER=/var/cache/cargo-target/debug/sw-broker bun providers/compute/fly-machines/test/conform.ts",
	)

	// Changing sdk/ts/provider-sdk/ fans out to every non-live mock conform provider (including
	// providers discovered via test/mock-*.ts) in targeted, not smoke, and skips any provider
	// with test/conform.ts but no test/mock-*.ts.
	sdkSmoke := planFor(Smoke, "bun", "", "sdk/ts/provider-sdk/src/index.ts")
	hasNot(t, sdkSmoke, "test/conform.ts", "sw-conform")

	sdkTargeted := planFor(Targeted, "bun", "", "sdk/ts/provider-sdk/src/index.ts")
	has(t, sdkTargeted,
		"cargo build --locked -p sw-conform -p sw-broker --bins",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/acme/test/conform.ts",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/blaxel/test/conform.ts",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/fly-machines/test/conform.ts",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/fly-sprites/test/conform.ts",
		"TMPDIR=/tmp SOMEWHERE_CONFORM=target/debug/sw-conform SOMEWHERE_BROKER=target/debug/sw-broker bun providers/compute/freestyle/test/conform.ts",
	)
	hasNot(t, sdkTargeted,
		"providers/compute/boxlite/test/conform.ts",
		"providers/compute/podman/test/conform.ts",
		"providers/compute/future-live/test/conform.ts",
		"providers/compute/browser-unkernel/test/conform.ts",
	)

	// Live-runtime providers (boxlite, podman), any future provider with test/conform.ts but
	// no test/mock-*.ts (future-live), and providers without test/conform.ts do not schedule sw-conform.
	for _, changed := range []string{
		"providers/compute/boxlite/src/provider.ts",
		"providers/compute/podman/src/provider.ts",
		"providers/compute/future-live/src/provider.ts",
		"providers/compute/browser-unkernel/src/provider.ts",
	} {
		p := planFor(Targeted, "bun", "", changed)
		hasNot(t, p, "test/conform.ts", "sw-conform")
	}

	// Without bun installed, targeted skips conform.ts and reports why.
	noBun := planFor(Targeted, "", "", "providers/compute/freestyle/src/provider.ts")
	hasNot(t, noBun, "test/conform.ts", "sw-conform")
	said(t, noBun, "Provider conform: freestyle changed, but bun is not installed; skipping test/conform.ts")
}

func TestSmokeRunsBoundaryAPICheckForSurfaceCrates(t *testing.T) {
	// Changing a surface crate (e.g. sw-kernel) schedules `sw-boundary --test api` in smoke.
	surface := choose(Smoke, "core/kernel/src/compact.rs")
	has(t, surface, "cargo test --locked -p sw-boundary --test api")

	// Changing a client surface crate (sw-client-core) also schedules it.
	client := choose(Smoke, "clients/core/src/lib.rs")
	has(t, client, "cargo test --locked -p sw-boundary --test api")

	// Changing a non-surface crate (e.g. sw-family-pools) does not schedule it.
	nonSurface := choose(Smoke, "families/pools/src/lib.rs")
	hasNot(t, nonSurface, "cargo test --locked -p sw-boundary --test api")
}
