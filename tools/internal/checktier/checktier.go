// Package checktier chooses the checks of the two quick tiers for a change (quality-loop.md,
// Q2, "The check tiers"). Smoke is the few-minute check for every change: compile everything,
// then format, lint and test only what the change touches. Targeted is the check for a
// finished feature: smoke, then the crash-sweep scenario files and the gates that exercise the
// change, from the map in targets.go, and the scripted evaluation and descriptor counts when
// the change reaches what they measure. Neither runs a live gate: targeted prints the live gate
// commands for the owner to approve. Each plan says what it chose and why, in a few lines an
// agent can quote.
package checktier

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// Tier is one of the two quick tiers.
type Tier string

// The tiers.
const (
	// Check is the inner-loop tier: compile and unit-test only the changed crates and Go
	// packages, skipping ast-grep, lint, spelling and reverse dependants.
	Check    Tier = "check"
	Smoke    Tier = "smoke"
	Targeted Tier = "targeted"
)

// Crate is one member of the Rust workspace, from cargo metadata.
type Crate struct {
	Name string
	// Dir is the crate's folder relative to the repository root.
	Dir string
	// Deps are the workspace members it depends on to build; DevDeps those its tests add.
	Deps    []string
	DevDeps []string
	// Lib says whether it has a library target, whose unit tests --lib runs.
	Lib bool
	// Features are the features it declares, default aside.
	Features []string
	// Tests are its integration test targets.
	Tests []TestTarget
}

// Package is one Go package of the cli module, from go list.
type Package struct {
	Path string
	// Dir is the package's folder relative to the repository root.
	Dir string
	// Imports are its imports and its tests' imports.
	Imports []string
	// Deps are every package its build depends on, directly or not.
	Deps []string
}

// Inputs are what a plan is chosen from.
type Inputs struct {
	// Base says what the change is measured from, such as "2ed3eb5d, the merge base with
	// origin/main".
	Base string
	// Changed are the repository-relative paths the change touches, deleted ones included.
	Changed []string
	// Exists says whether a changed path is still a file, for the tools that read files.
	Exists func(path string) bool
	// ReadDir lists entry names in a repository-relative directory, when available.
	ReadDir func(dir string) ([]string, error)
	// CargoTargetDir is Cargo's target directory (CARGO_TARGET_DIR), defaulting to "target"
	// when empty, so steps invoking built Cargo binaries (e.g. sw-conform, sw-broker) honor
	// custom Cargo target directories.
	CargoTargetDir string
	Crates         []Crate
	Packages       []Package
	// GOOS is the host's operating system: sw-guestd builds on Linux only.
	GOOS  string
	Tools Tools
	// GoTimes are the Go packages' test times, by path relative to the module, from the table
	// in gotimes.json: smoke leaves out an importer over ImporterBudgetSeconds.
	GoTimes map[string]GoTime
	// FullImporters switches the budget off: smoke runs every direct importer's tests. It is
	// FullImportersEnv set to 1.
	FullImporters bool
	// DepInfo is what the build units' dep-info says they read, for targeted's narrowing of a
	// change confined to a crate's tests/; nil when it was not read.
	DepInfo *DepInfo
	// Lock is a change to Cargo.lock, for targeted's narrowing of a change to it alone; nil
	// when it was not read, and LockWhy then says why when Cargo.lock changed.
	Lock    *LockChange
	LockWhy string
}

// Tools are the pinned tool versions cli/Makefile names, and what the host has.
type Tools struct {
	GolangciLint string
	Typos        string
	AstGrep      string
	// Shellcheck says whether shellcheck is on PATH; make shellcheck runs it in Docker
	// otherwise.
	Shellcheck bool
	// Bun is the path to the bun executable when installed; empty when Bun is unavailable.
	Bun string
}

// Group is the set of steps a step runs in. First runs serially; then Rust and Go run at
// once, each serially within itself; then Last runs serially. Only Rust and Last call cargo,
// so Cargo's lock on the build directory never crosses groups; Go's build cache is safe for
// concurrent use.
type Group string

// The groups.
const (
	// First holds the cheap checks, cheapest first: shell syntax, shellcheck, the structural
	// rules, spelling, the Rust format and the registers.
	First Group = "first"
	// Rust holds what calls cargo for the crates: compile, lint and tests.
	Rust Group = "rust"
	// Go holds what calls go for the packages: build, vet, tests and lint.
	Go Group = "go"
	// Last holds the make targets, which may call cargo and go both, and the scorecard chain.
	Last Group = "last"
)

// Phases are the groups in the order they run; the groups of one phase run at once.
var Phases = [][]Group{{First}, {Rust, Go}, {Last}}

// Step is one command of a plan.
type Step struct {
	// Why is the reason in a few words.
	Why string
	// Dir is where it runs, relative to the repository root: "" or "cli".
	Dir  string
	Env  []string
	Args []string
	// Group is the group it runs in.
	Group Group
	// Critical says that its failure stops every step: the running ones are ended and the rest
	// are not run. Any other step's failure is collected and the run goes on.
	Critical bool
	// Chain names the dependent steps it belongs to, such as the scorecard's: when one fails
	// or is skipped, the later steps of its chain are skipped.
	Chain string
	// Concurrent says this step may run concurrently with other Concurrent steps of the same
	// group and criticality (bounded by the executor's concurrency limit), while steps sharing
	// a non-empty Chain still run serially in order.
	Concurrent bool
}

// Kind is critical or collect, as the plan prints it.
func (s Step) Kind() string {
	if s.Critical {
		return "critical"
	}
	return "collect"
}

// RustTestCommand is the command that runs the Rust tests of crates, with flags such as
// --lib, --features faults or --test sweep, and testArgs after --, given to the test binary.
// No crates and a --workspace flag select every crate. Every Rust test run of smoke and
// targeted is built here. It runs cli/scripts/rust-test.sh, from the repository root, with
// cargo test's arguments: cargo-nextest when the pinned version is installed, beside cargo
// test for the doctests and the test binaries nextest cannot list, and cargo test alone,
// saying so, when it is not (development-loop-plan.md, phase 3).
func RustTestCommand(crates, flags, testArgs []string) []string {
	args := append(slices.Clone(rustTestPrefix), "--locked")
	args = append(append(args, flags...), packageFlags(crates)...)
	if len(testArgs) > 0 {
		args = append(append(args, "--"), testArgs...)
	}
	return args
}

// rustTestPrefix is the start of every command RustTestCommand builds; the structural test
// reads the flags after it.
var rustTestPrefix = []string{"tools/scripts/rust-test.sh"}

// rustTestArgs splits a Target's test arguments at --, into the flags and the test binary's
// arguments, for RustTestCommand.
func rustTestArgs(args []string) (flags, testArgs []string) {
	if i := slices.Index(args, "--"); i >= 0 {
		return args[:i], args[i+1:]
	}
	return args, nil
}

// Command is the step as a shell line, to print.
func (s Step) Command() string {
	quote := func(v string) string {
		if strings.ContainsAny(v, " '\"$*?|&;<>()^") || v == "" {
			return "'" + strings.ReplaceAll(v, "'", `'\''`) + "'"
		}
		return v
	}
	parts := make([]string, 0, len(s.Env)+len(s.Args))
	for _, e := range s.Env {
		if k, v, ok := strings.Cut(e, "="); ok {
			parts = append(parts, k+"="+quote(v))
		} else {
			parts = append(parts, quote(e))
		}
	}
	for _, arg := range s.Args {
		parts = append(parts, quote(arg))
	}
	line := strings.Join(parts, " ")
	if s.Dir != "" {
		line = "(cd " + s.Dir + " && " + line + ")"
	}
	return line
}

// Plan is a tier's checks for one change.
type Plan struct {
	Tier Tier
	// Said is what the plan chose and why, a line each.
	Said  []string
	Steps []Step
	// Suggest are the commands the tier does not run, for the owner to approve: the live
	// gates that exercise the change.
	Suggest []string
}

// workspaceFiles change every crate's build. The Cargo configuration sets every build's linker.
var workspaceFiles = []string{"Cargo.toml", "Cargo.lock", "clippy.toml", "rustfmt.toml", "deny.toml", "rust-toolchain.toml", "rust-toolchain", CargoConfig, DistConfig}

// change is a change's files sorted by what checks them.
type change struct {
	crates map[string]bool
	// crateFiles are each changed crate's changed files.
	crateFiles map[string][]string
	workspace  []string
	packages   map[string]bool
	goAll      []string
	shell      []string
	docs       []string
	scenarios  []string
	rules      map[string][]string
	unplaced   []string
	// read are the data files outside any package whose readers' tests smoke runs, and
	// readers those packages (dataReaders). The readers are kept apart from packages, which
	// decide what a change reaches beyond its own tests.
	read    []string
	readers map[string]bool
}

// dataReaders are the Go packages whose tests read a data file that is in no package, by the
// file's folder: the scorecard's thresholds and known failures, which TestTheRepositoryKnownFailuresHold
// and the thresholds tests read, and the findings a known failure names, since closing one
// deletes its file and must fail an entry that still names it (development-loop-plan.md,
// phase 7 item 5).
var dataReaders = []struct {
	prefix   string
	packages []string
}{
	{scorecardFiles, []string{toolsModule + "/internal/scorecard", toolsModule + "/cmd/sw-scorecard", toolsModule + "/cmd/sw-dev-loop"}},
	{findingsFiles, []string{toolsModule + "/internal/scorecard"}},
}

// findingsFiles is the folder of the open findings, one file each.
const findingsFiles = "docs/proposals/forge/core-platform/findings/"

// readersOf adds to c the packages whose tests read file.
func (c *change) readersOf(file string) {
	read := false
	for _, d := range dataReaders {
		if strings.HasPrefix(file, d.prefix) {
			for _, p := range d.packages {
				c.readers[p] = true
			}
			read = true
		}
	}
	if read {
		c.read = append(c.read, file)
	}
}

// NeedsPackages says whether the plan for changed reads the Go packages: only a path under
// a Go module root (clients/cli/, runtime/, tools/) is placed in a package (classify).
func NeedsPackages(changed []string) bool {
	return slices.ContainsFunc(changed, func(file string) bool {
		return goModuleDir(file) != ""
	})
}

// AffectedGoModules returns the subset of GoModules whose packages can be changed by or
// import any changed file, in GoModules order. When no file under a Go module changed it
// returns nil.
func AffectedGoModules(changed []string) []GoModule {
	hit := map[string]bool{}
	for _, file := range changed {
		if modDir := goModuleDir(file); modDir != "" {
			for _, dep := range goModuleDependants[modDir] {
				hit[dep] = true
			}
		}
	}
	return filterGoModules(hit)
}

// DirectGoModules returns the subset of GoModules that directly contain at least one
// changed file, in GoModules order. Used by the inner-loop check tier, which never tests
// importers across modules.
func DirectGoModules(changed []string) []GoModule {
	hit := map[string]bool{}
	for _, file := range changed {
		if modDir := goModuleDir(file); modDir != "" {
			hit[modDir] = true
		}
	}
	return filterGoModules(hit)
}

func filterGoModules(hit map[string]bool) []GoModule {
	if len(hit) == 0 {
		return nil
	}
	var out []GoModule
	for _, mod := range GoModules {
		if hit[mod.Dir] {
			out = append(out, mod)
		}
	}
	return out
}

var (
	cargoMembersBlock = regexp.MustCompile(`(?s)members\s*=\s*\[(.*?)\]`)
	cargoQuotedString = regexp.MustCompile(`"([^"]+)"`)
)

// workspaceMemberDirs reads the workspace member directories directly from root/Cargo.toml
// without spawning cargo metadata. Returns false if Cargo.toml cannot be parsed.
func workspaceMemberDirs(root string) ([]string, bool) {
	if root == "" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(root, "Cargo.toml")) // #nosec G304 -- the checkout's own workspace manifest.
	if err != nil {
		return nil, false
	}
	block := cargoMembersBlock.FindSubmatch(data)
	if block == nil {
		return nil, false
	}
	matches := cargoQuotedString.FindAllSubmatch(block[1], -1)
	if len(matches) == 0 {
		return nil, false
	}
	dirs := make([]string, 0, len(matches))
	for _, m := range matches {
		dirs = append(dirs, strings.TrimSuffix(string(m[1]), "/"))
	}
	return dirs, true
}

// NeedsCrates reports whether Choose or ChooseCI needs cargo metadata for changed. When no
// changed path lies under a workspace member directory (read directly from root/Cargo.toml)
// and no workspace-wide file changed, crate metadata cannot alter any tier's plan or CI
// scope, so sw-checks can skip spawning cargo metadata.
func NeedsCrates(root string, changed []string) bool {
	if len(changed) == 0 {
		return false
	}
	dirs, ok := workspaceMemberDirs(root)
	if !ok {
		return true
	}
	for _, file := range changed {
		if slices.Contains(workspaceFiles, file) {
			return true
		}
		for _, dir := range dirs {
			if file == dir || strings.HasPrefix(file, dir+"/") {
				return true
			}
		}
	}
	return false
}

// nonRustMakeTargets are make targets invoked by checktier plans that never invoke cargo or
// rustc, so a plan containing only them does not need the Rust linker/wrapper preflights.
var nonRustMakeTargets = map[string]bool{
	"doc-links":      true,
	"go-boundary":    true,
	"image-lint":     true,
	"registers-lint": true,
	"spellcheck":     true,
	"statecharts":    true,
	"workflow-audit": true,
	"workflow-lint":  true,
}

// PlanNeedsRustPreflight reports whether any step in steps invokes Cargo/Rust and therefore
// requires the mold linker and rustc-wrapper preflight checks.
func PlanNeedsRustPreflight(steps []Step) bool {
	for _, s := range steps {
		if len(s.Args) == 0 {
			continue
		}
		switch s.Args[0] {
		case "cargo", "tools/scripts/rust-test.sh":
			return true
		case "make":
			if len(s.Args) < 2 || !nonRustMakeTargets[s.Args[1]] {
				return true
			}
		}
	}
	return false
}

// classify sorts each changed path by the first rule that places it.
func classify(in Inputs) change {
	c := change{crates: map[string]bool{}, crateFiles: map[string][]string{}, packages: map[string]bool{}, readers: map[string]bool{}, rules: map[string][]string{}}
	crates := append([]Crate{}, in.Crates...)
	// The deepest folder first, so a crate inside another's folder wins.
	sort.Slice(crates, func(i, j int) bool { return len(crates[i].Dir) > len(crates[j].Dir) })
	packages := map[string]string{}
	for _, p := range in.Packages {
		packages[p.Dir] = p.Path
	}
	for _, file := range in.Changed {
		if strings.HasSuffix(file, ".sh") {
			c.shell = append(c.shell, file)
		}
		c.readersOf(file)
		switch {
		case slices.Contains(workspaceFiles, file):
			c.workspace = append(c.workspace, file)
			continue
		case strings.HasSuffix(file, ".md"):
			c.docs = append(c.docs, file)
			continue
		}
		if name, ok := scenarioFile(file); ok {
			c.scenarios = append(c.scenarios, name)
			continue
		}
		if crate := crateOf(crates, file); crate != "" {
			c.crates[crate] = true
			c.crateFiles[crate] = append(c.crateFiles[crate], file)
			continue
		}
		if goModuleDir(file) != "" {
			// A file of the gates is its package's and the gates' rule's both.
			r, ruled := ruleFor(file)
			if ruled {
				c.rules[r.name] = append(c.rules[r.name], file)
			}
			if pkg := packageOf(packages, path.Dir(file)); pkg != "" {
				c.packages[pkg] = true
			} else if !ruled {
				c.goAll = append(c.goAll, file)
			}
			continue
		}
		if r, ok := ruleFor(file); ok {
			c.rules[r.name] = append(c.rules[r.name], file)
			continue
		}
		c.unplaced = append(c.unplaced, file)
	}
	return c
}

// scenarioFile answers the scenario a crash-sweep fixture holds: scenario-s3.yaml holds S3.
func scenarioFile(file string) (string, bool) {
	dir, base := path.Split(file)
	if dir != fixtures+"/" || !strings.HasPrefix(base, "scenario-s") || !strings.HasSuffix(base, ".yaml") {
		return "", false
	}
	return strings.ToUpper(strings.TrimSuffix(strings.TrimPrefix(base, "scenario-"), ".yaml")), true
}

func crateOf(crates []Crate, file string) string {
	for _, c := range crates {
		if strings.HasPrefix(file, c.Dir+"/") {
			return c.Name
		}
	}
	return ""
}

// packageOf is the Go package whose folder holds dir, the nearest one up.
func packageOf(packages map[string]string, dir string) string {
	for d := dir; d != "." && d != "/" && d != ""; d = path.Dir(d) {
		if p, ok := packages[d]; ok {
			return p
		}
	}
	return ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func listed(names []string) string {
	if len(names) == 0 {
		return "none"
	}
	return strings.Join(names, ", ")
}

// planner builds a plan: say records what it chose, add a step.
type planner struct {
	p *Plan
}

func (b planner) say(format string, args ...any) {
	b.p.Said = append(b.p.Said, fmt.Sprintf(format, args...))
}

// add appends s. A Rust test run carries NEXTEST_PROFILE set to the tier (smoke for check),
// so nextest runs it under .config/nextest.toml's smoke or targeted profile; cargo test ignores
// the variable.
func (b planner) add(s Step) {
	if len(s.Args) > len(rustTestPrefix) && slices.Equal(s.Args[:len(rustTestPrefix)], rustTestPrefix) {
		profile := b.p.Tier
		if profile == Check {
			profile = Smoke
		}
		s.Env = append(slices.Clone(s.Env), "NEXTEST_PROFILE="+string(profile))
	}
	// Two reasons can choose one command, such as every crate's tests for a workspace file
	// and for the test runner's configuration: it runs once.
	for _, had := range b.p.Steps {
		if had.Dir == s.Dir && had.Chain == s.Chain && slices.Equal(had.Env, s.Env) && slices.Equal(had.Args, s.Args) {
			return
		}
	}
	b.p.Steps = append(b.p.Steps, s)
}

func hasAnyRule(c change, names ...string) bool {
	for _, n := range names {
		if len(c.rules[n]) > 0 {
			return true
		}
	}
	return false
}

// rustCheckNeeded says whether the change can affect Rust compilation.
func rustCheckNeeded(c change) bool {
	return len(c.crates) > 0 || len(c.workspace) > 0 || len(c.scenarios) > 0 || len(c.unplaced) > 0 ||
		hasAnyRule(c, "the app contract", "the kernel's fixtures", "the Rust test runner's configuration", modelsRule, "the boundary policy", "the planted proofs of the Rust bans")
}

// goBuildNeeded says whether the change can affect Go compilation.
func goBuildNeeded(c change) bool {
	return len(c.packages) > 0 || len(c.goAll) > 0 || len(c.read) > 0 || len(c.unplaced) > 0 ||
		hasAnyRule(c, "the app contract", "the kernel's fixtures", "the gates", "the gates' kill driver", "the evaluation's harness tests", "the generated capability names")
}

// affectedGoBuildModules returns the Go modules whose build a change can affect, in
// GoModules order. Modules that cannot import the changed module(s) are skipped (verified
// against the real go.mod files by TestGoModuleDependantsMatchesGoMod).
func affectedGoBuildModules(c change) []GoModule {
	if len(c.unplaced) > 0 || hasAnyRule(c, "the app contract", "the kernel's fixtures", "the generated capability names") {
		return GoModules
	}
	hit := map[string]bool{}
	mark := func(modDir string) {
		for _, dep := range goModuleDependants[modDir] {
			hit[dep] = true
		}
	}
	markPkg := func(pkg string) {
		for _, mod := range GoModules {
			if pkg == mod.Path || strings.HasPrefix(pkg, mod.Path+"/") {
				mark(mod.Dir)
				return
			}
		}
	}
	for pkg := range c.packages {
		markPkg(pkg)
	}
	for _, f := range c.goAll {
		if modDir := goModuleDir(f); modDir != "" {
			mark(modDir)
		}
	}
	for pkg := range c.readers {
		markPkg(pkg)
	}
	if hasAnyRule(c, "the gates", "the gates' kill driver", "the evaluation's harness tests") {
		mark("tools")
	}
	if mods := filterGoModules(hit); len(mods) > 0 {
		return mods
	}
	return GoModules
}

// Choose is the tier's plan for the change. Its steps are in the order they run: the groups
// in the order of Phases, each group's steps in the order they were chosen.
func Choose(tier Tier, in Inputs) Plan {
	c := classify(in)
	p := Plan{Tier: tier}
	b := planner{&p}
	b.say("%d files changed since %s", len(in.Changed), in.Base)

	changed := sortedKeys(c.crates)
	if in.GOOS == "darwin" {
		changed = slices.DeleteFunc(changed, func(n string) bool { return n == "sw-guestd" })
	}
	pkgs := sortedKeys(c.packages)
	goModDirs := changedGoModuleDirs(c.goAll)
	goModule := len(goModDirs) > 0

	if tier == Check {
		chooseCheck(b, in, c, changed, pkgs, goModDirs)
		sortSteps(&p)
		b.say("Order: %s", phaseLine(p.Steps))
		return p
	}

	// Compile only the languages the change can affect. In smoke, a crate change checks the
	// changed crates with --all-targets and their transitive reverse dependants with --lib --bins,
	// avoiding compiling ~90 untouched integration test binaries on every edit.
	if rustCheckNeeded(c) {
		if tier == Smoke && len(c.workspace) == 0 && len(changed) > 0 {
			args := append([]string{"cargo", "check", "--locked", "--all-targets"}, packageFlags(changed)...)
			b.add(Step{Group: Rust, Critical: true, Why: "compile the changed crates and their tests", Args: args})
			revDeps := reverseDependantsOf(in.Crates, c.crates)
			if in.GOOS == "darwin" {
				revDeps = slices.DeleteFunc(revDeps, func(n string) bool { return n == "sw-guestd" })
			}
			if len(revDeps) > 0 {
				hasLib := map[string]bool{}
				for _, cr := range in.Crates {
					hasLib[cr.Name] = cr.Lib
				}
				anyLib := false
				for _, name := range revDeps {
					if hasLib[name] {
						anyLib = true
						break
					}
				}
				rargs := []string{"cargo", "check", "--locked"}
				if anyLib {
					rargs = append(rargs, "--lib", "--bins")
				} else {
					rargs = append(rargs, "--bins")
				}
				rargs = append(rargs, packageFlags(revDeps)...)
				b.add(Step{Group: Rust, Critical: true, Why: "compile downstream crates (lib and bins)", Args: rargs})
			}
		} else {
			check := []string{"cargo", "check", "--workspace", "--all-targets", "--locked"}
			if in.GOOS == "darwin" {
				check = append(check, "--exclude", "sw-guestd")
			}
			b.add(Step{Group: Rust, Critical: true, Why: "compile every crate and its tests", Args: check})
		}
	}
	if goBuildNeeded(c) {
		for _, mod := range affectedGoBuildModules(c) {
			b.add(Step{Group: Go, Critical: true, Concurrent: true, Dir: mod.Dir, Why: "compile every Go package and link every command in " + mod.Dir, Args: []string{"go", "build", "-buildvcs=false", "-o", GoCompileDir, "./..."}})
		}
	}

	// Rust.
	byName := map[string]Crate{}
	for _, cr := range in.Crates {
		byName[cr.Name] = cr
	}
	dependants := dependantsOf(in.Crates, c.crates)
	var format Step
	switch {
	case len(c.workspace) > 0:
		b.say("Rust: workspace files changed (%s): format and lint every crate; tests of changed crates only (%s)", listed(c.workspace), listed(changed))
		format = Step{Group: First, Concurrent: true, Why: "format of every crate", Args: []string{"cargo", "fmt", "--all", "--check"}}
		b.add(Step{Group: Rust, Why: "lint every crate", Args: clippy(in.GOOS, nil)})
	case len(changed) > 0:
		b.say("Rust: crates changed: %s; their direct dependants, unit tests only: %s", listed(changed), listed(dependants))
		format = Step{Group: First, Concurrent: true, Why: "format of the changed crates", Args: append([]string{"cargo", "fmt", "--check"}, packageFlags(changed)...)}
		b.add(Step{Group: Rust, Why: "lint the changed crates", Args: clippy(in.GOOS, changed)})
	default:
		b.say("Rust: no crate changed")
	}
	if len(changed) > 0 {
		b.add(Step{Group: Rust, Why: "the changed crates' tests", Args: RustTestCommand(changed, nil, nil)})
	}
	// A crate whose own tests include files only a feature compiles runs them with it too.
	for _, name := range changed {
		if features, ok := featureTests[name]; ok {
			b.add(Step{Group: Rust, Why: name + "'s tests with " + strings.Join(features, ","), Args: RustTestCommand([]string{name}, []string{"--features", strings.Join(features, ",")}, nil)})
		}
	}
	if tier == Smoke && slices.ContainsFunc(changed, func(n string) bool { return slices.Contains(wiringCrates, n) }) {
		b.say("Rust: swd's daemon-wiring rows on the real binaries, for a change to %s", listed(wiringCrates))
		b.add(Step{Group: Rust, Why: "swd's daemon-wiring rows on the real swd-harness", Args: RustTestCommand([]string{"swd"}, wiringRows, nil)})
	}
	if tier == Smoke && hasRustRule12File(in.Changed) {
		b.add(Step{
			Group: Rust,
			Why:   "sw-boundary Rule 12 file-size ceiling check for changed Rust files",
			Args:  []string{"cargo", "test", "--locked", "-p", "sw-boundary", "--test", "boundary", "every_file_keeps_its_size_limit"},
		})
	}
	if tier == Smoke && slices.ContainsFunc(changed, func(n string) bool { return slices.Contains(surfaceAPICrates, n) }) {
		b.add(Step{
			Group: Rust,
			Why:   "sw-boundary public API listing check for changed surface crates",
			Args:  []string{"cargo", "test", "--locked", "-p", "sw-boundary", "--test", "api"},
		})
	}
	var withLib, withoutLib []string
	for _, d := range dependants {
		if byName[d].Lib {
			withLib = append(withLib, d)
		} else {
			withoutLib = append(withoutLib, d)
		}
	}
	if len(withLib) > 0 {
		b.add(Step{Group: Rust, Why: "the direct dependants' unit tests", Args: RustTestCommand(withLib, []string{"--lib"}, nil)})
	}
	if len(withoutLib) > 0 {
		b.say("Rust: dependants with no library, so no unit tests in smoke: %s", listed(withoutLib))
	}

	// Go.
	importers := importersOf(in.Packages, c.packages)
	lintCmd := func(modDir string, rels []string) []string {
		return append([]string{"go", "run", "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@" + in.Tools.GolangciLint, "run", "--config", golangciConfig(modDir)}, rels...)
	}
	switch {
	case goModule:
		b.say("Go: go.mod or go.sum changed: vet, test and lint every package in %s", listed(goModDirs))
		for _, modDir := range goModDirs {
			b.add(Step{Group: Go, Concurrent: true, Dir: modDir, Why: "vet every package in " + modDir, Args: []string{"go", "vet", "./..."}})
			b.add(Step{Group: Go, Concurrent: true, Dir: modDir, Why: "every package's tests in " + modDir, Args: []string{"go", "test", "./..."}})
			b.add(Step{Group: Go, Concurrent: true, Chain: golangciLintChain, Dir: modDir, Why: "lint every package in " + modDir, Args: lintCmd(modDir, []string{"./..."})})
		}
	case len(pkgs) > 0:
		b.say("Go: packages changed: %s; their direct importers: %s", listed(shortPaths(pkgs)), listed(shortPaths(importers)))
		switch {
		case tier == Smoke && in.FullImporters:
			b.say("Go: %s=1: every direct importer's tests run, the %d s budget is off", FullImportersEnv, ImporterBudgetSeconds)
		case tier == Smoke:
			var slow []string
			importers, slow = withinBudget(importers, in.GoTimes)
			if len(slow) > 0 {
				b.say("Go: importers over the %d s budget, left to targeted: %s; %s=1 runs them in smoke", ImporterBudgetSeconds, strings.Join(slow, ", "), FullImportersEnv)
			}
		}
		for _, g := range groupByModule(pkgs) {
			b.add(Step{Group: Go, Concurrent: true, Dir: g.Mod.Dir, Why: "vet the changed packages", Args: append([]string{"go", "vet"}, g.Rels...)})
		}
		if tier == Smoke {
			for _, g := range groupByModule(append(slices.Clone(pkgs), importers...)) {
				b.add(Step{Group: Go, Concurrent: true, Dir: g.Mod.Dir, Why: "the changed packages' and their importers' tests", Args: append([]string{"go", "test"}, g.Rels...)})
			}
		} else {
			trans := transitiveImportersOf(in.Packages, c.packages)
			b.say("Go: targeted tests the changed packages and their transitive importers: %s", listed(shortPaths(trans)))
			for _, g := range groupByModule(append(slices.Clone(pkgs), trans...)) {
				b.add(Step{Group: Go, Concurrent: true, Dir: g.Mod.Dir, Why: "the changed packages' and their transitive importers' tests", Args: append([]string{"go", "test"}, g.Rels...)})
			}
		}
		for _, g := range groupByModule(pkgs) {
			b.add(Step{Group: Go, Concurrent: true, Chain: golangciLintChain, Dir: g.Mod.Dir, Why: "lint the changed packages", Args: lintCmd(g.Mod.Dir, g.Rels)})
		}
	default:
		b.say("Go: no package changed")
	}
	if readers := slices.DeleteFunc(sortedKeys(c.readers), func(p string) bool {
		return c.packages[p] || slices.Contains(importers, p)
	}); len(c.read) > 0 && !goModule {
		b.say("Go: data files whose readers' tests run (%s): %s", listed(c.read), listed(shortPaths(sortedKeys(c.readers))))
		for _, g := range groupByModule(readers) {
			b.add(Step{Group: Go, Concurrent: true, Dir: g.Mod.Dir, Why: "the tests that read the changed data files", Args: append([]string{"go", "test"}, g.Rels...)})
		}
	}
	if unread := slices.DeleteFunc(slices.Clone(c.goAll), func(f string) bool { return slices.Contains(c.read, f) }); len(unread) > 0 && !goModule {
		b.say("Go: files in no package (%s): smoke tests none of them; targeted runs every package's tests", listed(unread))
	}

	// The cheap checks, cheapest first: shell syntax, shellcheck, the structural rules,
	// spelling, the Rust format and the registers.
	shell := existing(in, c.shell)
	if len(shell) > 0 {
		for _, f := range shell {
			b.add(Step{Group: First, Concurrent: true, Why: "shell syntax", Args: []string{"bash", "-n", f}})
		}
		if in.Tools.Shellcheck {
			b.add(Step{Group: First, Concurrent: true, Why: "shellcheck the changed scripts", Args: append([]string{"shellcheck", "-x", "-e", "SC1091"}, shell...)})
		} else {
			b.say("Shell: shellcheck is not on PATH; make shellcheck runs it in Docker")
		}
	}
	astGrep := Step{Group: First, Critical: true, Concurrent: true, Why: "the structural rules under lint/ast-grep",
		Env: []string{"AST_GREP_VERSION=" + in.Tools.AstGrep}, Args: []string{"tools/scripts/ast-grep.sh", "."}}
	if tier == Smoke {
		b.say("ast-grep: the rules under lint/ast-grep over the whole tree, on every change; a tracked file that passed the same rules unchanged is not scanned again (%s)", AstGrepCache)
		astGrep.Args = []string{"tools/scripts/ast-grep.sh", "--cache", AstGrepCache, "."}
	} else {
		b.say("ast-grep: the rules under lint/ast-grep over every file of the tree, on every change")
	}
	b.add(astGrep)
	if slices.ContainsFunc(in.Changed, astGrepInput) {
		b.say("ast-grep: the script, its test or the rules changed: %s, about 1 s", astGrepTest)
		b.add(Step{Group: First, Concurrent: true, Why: "the structural rules' script: its file list and its cache", Args: []string{astGrepTest}})
	}
	if slices.ContainsFunc(in.Changed, runtimeInstallInput) {
		b.say("Runtime install: the script or its test changed: %s, about 20 s", runtimeInstallTest)
		b.add(Step{Group: First, Concurrent: true, Why: "the runtime install script's refusals and its check after the restart", Args: []string{runtimeInstallTest}})
	}
	for _, testPath := range pairedShellTests(in) {
		b.say("Shell test: %s", testPath)
		b.add(Step{Group: First, Concurrent: true, Why: "shell script test " + testPath, Args: []string{testPath}})
	}
	if files := existing(in, in.Changed); len(files) > 0 {
		b.add(Step{Group: First, Concurrent: true, Why: "spelling of the changed files", Args: append([]string{"uvx", "typos@" + in.Tools.Typos, "--format", "brief", "--force-exclude"}, files...)})
	}
	if format.Args != nil {
		b.add(format)
	}
	if n := len(slices.DeleteFunc(slices.Clone(in.Changed), func(p string) bool { return !registerFile(p) })); n > 0 {
		b.say("Registers: %d files of the findings or the implementation log changed: make registers-lint", n)
		b.add(Step{Group: First, Concurrent: true, Why: "the register entries the change touches, and no hand edit of an index", Args: []string{"make", "registers-lint"}})
	}
	models(b, c)
	typescript(b, in, c)
	wiringChecks(b, in)
	if tier == Targeted {
		targeted(b, in, c, changed)
	} else if len(c.unplaced) > 0 {
		b.say("Unplaced: %s: smoke checks only their spelling", listed(c.unplaced))
	}
	if tier == Smoke {
		b.say("No sweep and no live gate: make targeted runs the sweep files and gates the change reaches")
	}
	sortSteps(&p)
	b.say("Order: %s", phaseLine(p.Steps))
	return p
}

func sortSteps(p *Plan) {
	order := map[Group]int{}
	for i, phase := range Phases {
		for _, g := range phase {
			order[g] = i*2 + slices.Index(phase, g)
		}
	}
	sort.SliceStable(p.Steps, func(i, j int) bool { return order[p.Steps[i].Group] < order[p.Steps[j].Group] })
}

// chooseCheck plans the inner-loop check tier: compile and unit-test only the changed crates
// and Go packages, skipping ast-grep, lint, spelling and reverse dependants.
func chooseCheck(b planner, in Inputs, c change, changed, pkgs, goModDirs []string) {
	switch {
	case len(c.workspace) > 0:
		check := []string{"cargo", "check", "--workspace", "--locked"}
		if in.GOOS == "darwin" {
			check = append(check, "--exclude", "sw-guestd")
		}
		b.say("Rust: workspace files changed (%s): compile workspace", listed(c.workspace))
		b.add(Step{Group: Rust, Critical: true, Why: "compile every crate", Args: check})
	case len(changed) > 0:
		b.say("Rust: inner-loop check and tests for %s only (no dependants, clippy or ast-grep)", listed(changed))
		args := append([]string{"cargo", "check", "--locked", "--all-targets"}, packageFlags(changed)...)
		b.add(Step{Group: Rust, Critical: true, Why: "compile the changed crates and their tests", Args: args})
		b.add(Step{Group: Rust, Why: "the changed crates' tests", Args: RustTestCommand(changed, nil, nil)})
	default:
		b.say("Rust: no crate changed")
	}
	switch {
	case len(goModDirs) > 0:
		b.say("Go: go.mod or go.sum changed: build every package in %s", listed(goModDirs))
		for _, modDir := range goModDirs {
			b.add(Step{Group: Go, Critical: true, Concurrent: true, Dir: modDir, Why: "compile every Go package and link every command in " + modDir, Args: []string{"go", "build", "-buildvcs=false", "-o", GoCompileDir, "./..."}})
		}
	case len(pkgs) > 0:
		b.say("Go: inner-loop tests for %s only (no importers or lint)", listed(shortPaths(pkgs)))
		for _, g := range groupByModule(pkgs) {
			b.add(Step{Group: Go, Concurrent: true, Dir: g.Mod.Dir, Why: "the changed packages' tests", Args: append([]string{"go", "test"}, g.Rels...)})
		}
	default:
		b.say("Go: no package changed")
	}
}

// models adds, in both tiers, the checks of the TLA+ models when a model or its checker
// changed: TLC over every model, in make statecharts, and the statechart test that reads
// the models' .cfg rules. Together they take about 10 s, and nothing else in smoke reads a
// model, so a broken guard or a renamed rule would otherwise pass smoke. Targeted's map names
// the same two steps, which run once.
func models(b planner, c change) {
	files := c.rules[modelsRule]
	if len(files) == 0 {
		return
	}
	t := rulesByName[modelsRule].target
	b.say("Models: %s changed: TLC over every model and the statechart test, about 10 s", listed(files))
	for _, args := range t.Tests {
		flags, testArgs := rustTestArgs(args)
		b.add(Step{Group: Rust, Why: modelsRule + ": " + t.Why, Args: RustTestCommand(nil, flags, testArgs)})
	}
	for _, target := range t.Make {
		b.add(Step{Group: Last, Why: "make " + target, Args: []string{"make", target}})
	}
}

// typescriptChain chains offline bun install before bun test so a failed install skips bun test.
const typescriptChain = "typescript"

// providerConformChain serializes building sw-conform and sw-broker before running
// self-contained TypeScript compute provider test/conform.ts harnesses in targeted.
const providerConformChain = "provider-conform"

// liveConformProviders are compute providers whose test/conform.ts drives a live local host
// runtime (BoxLite VM / rootless Podman) rather than a self-contained mock + sw-conform;
// targeted runs no live gates.
var liveConformProviders = map[string]bool{
	"boxlite": true,
	"podman":  true,
}

// alternateMockConformFiles maps provider kinds whose mock server filename does not match
// the default `mock-<kind>.ts` naming convention.
var alternateMockConformFiles = map[string]string{
	"fly-machines": "mock-fly.ts",
}

// knownMockConformProviders are the non-live TypeScript compute provider kinds checked when
// sdk/ts/provider-sdk/ changes so every mock conform harness present runs in targeted.
// Changes under providers/compute/<kind>/ also discover any new <kind> directly.
var knownMockConformProviders = []string{
	"blaxel",
	"boat",
	"browser-unkernel",
	"daytona",
	"e2b",
	"exe",
	"fly-machines",
	"fly-sprites",
	"freestyle",
	"gcp",
	"instabox",
	"lima",
	"modal",
	"unikraft-cloud",
	"vercel",
}

// typescript adds, in both smoke and targeted, a fast `bun test` run covering the TypeScript
// packages and blueprints touched by the change. When bun.lock exists, it runs
// `bun install --frozen-lockfile --offline` first in First so fresh checkouts without
// node_modules/ populate dependencies offline before bun test executes.
func typescript(b planner, in Inputs, c change) {
	files := c.rules[typescriptRule]
	if len(files) == 0 {
		return
	}
	if in.Tools.Bun == "" {
		b.say("TypeScript: %s changed, but bun is not installed; skipping bun test", listed(files))
		return
	}
	testDirs := tsTestTargets(files)
	typecheckDirs := tsTypecheckTargets(files, in.Exists)
	if len(testDirs) == 0 && len(typecheckDirs) == 0 {
		return
	}
	chain := ""
	if in.Exists != nil && in.Exists("bun.lock") {
		chain = typescriptChain
		b.say("TypeScript: bun.lock present: bun install --frozen-lockfile --offline before bun test")
		b.add(Step{
			Group:      First,
			Chain:      chain,
			Concurrent: true,
			Why:        "populate TypeScript dependencies offline before bun test",
			Args:       []string{in.Tools.Bun, "install", "--frozen-lockfile", "--offline"},
		})
	}
	if len(testDirs) > 0 {
		b.say("TypeScript: %s changed: bun test --parallel over %s", listed(files), listed(testDirs))
		b.add(Step{
			Group:      First,
			Chain:      chain,
			Concurrent: true,
			Why:        "TypeScript tests for the changed SDKs, providers and blueprints",
			Args:       append([]string{in.Tools.Bun, "test", "--parallel", "--timeout", "15000"}, testDirs...),
		})
	}
	for _, pkgDir := range typecheckDirs {
		b.add(Step{
			Group:      First,
			Chain:      chain,
			Concurrent: true,
			Dir:        pkgDir,
			Why:        "TypeScript typecheck (tsc --noEmit) for " + pkgDir,
			Args:       []string{in.Tools.Bun, "x", "tsc", "--noEmit"},
		})
	}
}

func tsTypecheckTargets(files []string, exists func(string) bool) []string {
	seen := map[string]bool{}
	isTS := func(f string) bool {
		return strings.HasSuffix(f, ".ts") || strings.HasSuffix(f, ".tsx")
	}
	hasTSPackage := func(dir, file string) bool {
		if isTS(file) {
			return true
		}
		return exists != nil && exists(dir+"/package.json")
	}
	add := func(dir string, required bool) {
		if !required && exists != nil && !exists(dir+"/tsconfig.json") {
			return
		}
		seen[dir] = true
	}
	for _, f := range files {
		switch {
		case strings.HasPrefix(f, "clients/ts/"):
			add("clients/ts", hasTSPackage("clients/ts", f))
		case strings.HasPrefix(f, "sdk/ts/"):
			rest := strings.TrimPrefix(f, "sdk/ts/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				dir := "sdk/ts/" + pkg
				add(dir, hasTSPackage(dir, f))
			}
		case strings.HasPrefix(f, "providers/compute/"):
			rest := strings.TrimPrefix(f, "providers/compute/")
			if pkg, sub, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				dir := "providers/compute/" + pkg
				add(dir, hasTSPackage(dir, f))
				if strings.HasPrefix(sub, "bridge/") {
					bridgeDir := dir + "/bridge"
					if exists == nil || exists(bridgeDir+"/tsconfig.json") || exists(bridgeDir+"/package.json") {
						add(bridgeDir, exists != nil && exists(bridgeDir+"/package.json"))
					}
				}
			}
		case strings.HasPrefix(f, "providers/ingress/"):
			rest := strings.TrimPrefix(f, "providers/ingress/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				dir := "providers/ingress/" + pkg
				add(dir, hasTSPackage(dir, f))
			}
		case strings.HasPrefix(f, "providers/network/"):
			rest := strings.TrimPrefix(f, "providers/network/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				dir := "providers/network/" + pkg
				add(dir, hasTSPackage(dir, f))
			}
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func tsTestTargets(files []string) []string {
	seen := map[string]bool{}
	add := func(dir string) { seen[dir] = true }
	for _, f := range files {
		switch {
		case f == "package.json", f == "bun.lock":
			add("clients/ts/test")
			add("sdk/ts/provider-sdk/test")
			add("sdk/ts/alchemy/test")
			add("providers/compute")
			add("providers/ingress")
			add("providers/network")
		case strings.HasPrefix(f, "clients/ts/"):
			add("clients/ts/test")
			add("sdk/ts/alchemy/test")
		case strings.HasPrefix(f, "sdk/ts/provider-sdk/"):
			add("sdk/ts/provider-sdk/test")
			add("providers/compute")
			add("providers/ingress")
			add("providers/network")
		case strings.HasPrefix(f, "sdk/ts/alchemy/"), strings.HasPrefix(f, "blueprints/"):
			add("sdk/ts/alchemy/test")
		case strings.HasPrefix(f, "providers/compute/"):
			rest := strings.TrimPrefix(f, "providers/compute/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				add("providers/compute/" + pkg + "/test")
			}
		case strings.HasPrefix(f, "providers/ingress/"):
			rest := strings.TrimPrefix(f, "providers/ingress/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				add("providers/ingress/" + pkg + "/test")
			}
		case strings.HasPrefix(f, "providers/network/"):
			rest := strings.TrimPrefix(f, "providers/network/")
			if pkg, _, ok := strings.Cut(rest, "/"); ok && pkg != "" {
				add("providers/network/" + pkg + "/test")
			}
		case strings.HasPrefix(f, "testing/bench/"):
			add("testing/bench/test")
		case strings.HasPrefix(f, "testing/provider-testcloud/"):
			add("sdk/ts/provider-sdk/test")
		case strings.HasPrefix(f, "evals/fixtures/gwr-two-branch/"):
			add("evals/fixtures/gwr-two-branch/test")
		}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func hasMockConformFixture(kind string, exists func(string) bool, readDir func(string) ([]string, error)) bool {
	if exists == nil {
		return false
	}
	testDir := "providers/compute/" + kind + "/test"
	if exists(testDir + "/mock-" + kind + ".ts") {
		return true
	}
	if alt, ok := alternateMockConformFiles[kind]; ok && exists(testDir+"/"+alt) {
		return true
	}
	if readDir != nil {
		if names, err := readDir(testDir); err == nil {
			for _, name := range names {
				if strings.HasPrefix(name, "mock-") && strings.HasSuffix(name, ".ts") && exists(testDir+"/"+name) {
					return true
				}
			}
		}
	}
	return false
}

func tsConformTargets(files []string, exists func(string) bool, readDir func(string) ([]string, error)) []string {
	if exists == nil {
		return nil
	}
	seen := map[string]bool{}
	add := func(kind string) {
		if kind == "" || liveConformProviders[kind] {
			return
		}
		if exists("providers/compute/"+kind+"/test/conform.ts") && hasMockConformFixture(kind, exists, readDir) {
			seen[kind] = true
		}
	}
	for _, f := range files {
		switch {
		case strings.HasPrefix(f, "providers/compute/"):
			rest := strings.TrimPrefix(f, "providers/compute/")
			if kind, _, ok := strings.Cut(rest, "/"); ok {
				add(kind)
			}
		case strings.HasPrefix(f, "sdk/ts/provider-sdk/"):
			for _, kind := range knownMockConformProviders {
				add(kind)
			}
			if readDir != nil {
				if names, err := readDir("providers/compute"); err == nil {
					for _, name := range names {
						add(name)
					}
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for kind := range seen {
		out = append(out, kind)
	}
	sort.Strings(out)
	return out
}

// tsProviderConform adds targeted-only mock conformance runs for changed TypeScript compute
// providers (or all mock-conform compute providers when sdk/ts/provider-sdk/ changes).
// Steps run in Last under providerConformChain so bun install (First) and Rust builds finish
// first and sw-conform/sw-broker are built before executing each test/conform.ts harness.
func tsProviderConform(b planner, in Inputs, c change) {
	files := c.rules[typescriptRule]
	if len(files) == 0 {
		return
	}
	kinds := tsConformTargets(files, in.Exists, in.ReadDir)
	if len(kinds) == 0 {
		return
	}
	if in.Tools.Bun == "" {
		b.say("Provider conform: %s changed, but bun is not installed; skipping test/conform.ts", listed(kinds))
		return
	}
	targetDir := strings.TrimSpace(in.CargoTargetDir)
	if targetDir == "" {
		targetDir = "target"
	}
	conformBin := path.Join(filepath.ToSlash(targetDir), "debug", "sw-conform")
	brokerBin := path.Join(filepath.ToSlash(targetDir), "debug", "sw-broker")
	b.say("Provider conform: build sw-conform and sw-broker, then run test/conform.ts for %s", listed(kinds))
	b.add(Step{
		Group: Last,
		Chain: providerConformChain,
		Why:   "build sw-conform and sw-broker for TypeScript compute provider conformance",
		Args:  []string{"cargo", "build", "--locked", "-p", "sw-conform", "-p", "sw-broker", "--bins"},
	})
	for _, kind := range kinds {
		conformPath := "providers/compute/" + kind + "/test/conform.ts"
		b.add(Step{
			Group: Last,
			Chain: providerConformChain,
			Env: []string{
				"TMPDIR=/tmp",
				"SOMEWHERE_CONFORM=" + conformBin,
				"SOMEWHERE_BROKER=" + brokerBin,
			},
			Why:  "TypeScript compute provider conformance harness for " + kind,
			Args: []string{in.Tools.Bun, conformPath},
		})
	}
}

func hasRustRule12File(changed []string) bool {
	for _, f := range changed {
		if !strings.HasSuffix(f, ".rs") {
			continue
		}
		if strings.HasPrefix(f, "core/") || strings.HasPrefix(f, "daemon/") || strings.HasPrefix(f, "families/") {
			return true
		}
	}
	return false
}

const wiringCheckPattern = "^Test(DockerSocketFallbackParity|ComputeProviderPackageScriptsAndCLIWiring|ComputeProviderAllocatableLifecycleVerbCoupling|ComputeProviderSDKAndMockPortability|ComputeProviderUpstreamContractManifests|ComputeProviderFileTransferContract|IngressAndNetworkProviderPackageScripts|TypeScriptPackagesHaveTsconfigCoverage|RecurringCapabilitiesNotSubmittedByCLI|CLITimeoutFlagsAcceptDurations|CLIOpResultReadsHydrateSpilledArtifacts|VPNGatewayPrefixAndSocketParity|SwNetdPackagingParity|BundleRoleConformanceMatrixParity)$"

// bundleRoleParityFiles are the files TestBundleRoleConformanceMatrixParity reads or that hold
// the role registry it guards (bundle-role-call-resilience-plan.md, Phase 7): a change to any
// runs the wiring checks in smoke.
var bundleRoleParityFiles = []string{
	"daemon/extensions/src/roles/kinds.rs",
	"daemon/extensions/src/roles.rs",
	"daemon/extensions/src/manifest.rs",
	"testing/conformance/src/bundle_matrix.rs",
}

// wiringChecks runs fast cross-lane parity tests whenever a change touches files whose
// invariants span lanes (CLI init Docker discovery vs sw-kind-docker socket candidates;
// compute/ingress/network provider bundles, SDK imports, and mock portability vs CLI metadata;
// TypeScript package tsconfig coverage; recurring Rust capabilities vs CLI root-intent
// submission; the extension host's registered bundle role kinds vs the bundle conformance
// matrix), and the CLI's two downward-only ratchets (cli_ratchet_test.go): no new numeric
// --timeout flag, and no new read of an Operation's Result that no hydration covers.
func wiringChecks(b planner, in Inputs) {
	var matched []string
	for _, f := range in.Changed {
		if slices.Contains(bundleRoleParityFiles, f) ||
			f == "clients/cli/pkg/cli/init_cmd.go" ||
			f == "clients/cli/pkg/cli/machine.go" ||
			f == "clients/cli/pkg/cli/provider.go" ||
			f == "tools/mk/go.mk" ||
			f == "tools/scripts/render-homebrew-formula.sh" ||
			strings.HasPrefix(f, ".github/workflows/") ||
			strings.HasPrefix(f, "clients/cli/pkg/updater/") ||
			strings.HasPrefix(f, "providers/compute/") ||
			strings.HasPrefix(f, "providers/ingress/") ||
			strings.HasPrefix(f, "providers/network/") ||
			strings.HasPrefix(f, "clients/ts/") ||
			strings.HasPrefix(f, "sdk/ts/") ||
			strings.HasPrefix(f, "clients/cli/pkg/cli/") ||
			strings.HasPrefix(f, "clients/cli/pkg/capability/") ||
			// The Result-hydration ratchet reads the Operation type from the contract package.
			strings.HasPrefix(f, "clients/cli/pkg/contract/") ||
			strings.HasPrefix(f, "families/") ||
			strings.HasPrefix(f, "daemon/swd/src/") {
			matched = append(matched, f)
		}
	}
	if len(matched) == 0 {
		return
	}
	b.say("Wiring: %s changed: cross-lane Docker socket, compute provider, recurring-capability and bundle role matrix wiring checks, and the CLI's timeout-flag and Result-hydration ratchets", listed(matched))
	b.add(Step{
		Group:      Go,
		Concurrent: true,
		Dir:        "tools",
		Why:        "cross-lane Docker socket parity, compute provider wiring, recurring-capability CLI guard, bundle role kinds vs the conformance matrix, and the CLI's timeout-flag and Result-hydration ratchets",
		Args:       []string{"go", "test", "./internal/checktier", "-run", wiringCheckPattern},
	})
}

// phaseLine says which groups run at once and how many steps each has, such as "first (3),
// then rust (4) and go (3) at once, then last (1)".
func phaseLine(steps []Step) string {
	count := map[Group]int{}
	for _, s := range steps {
		count[s.Group]++
	}
	var parts []string
	for _, phase := range Phases {
		var groups []string
		for _, g := range phase {
			if count[g] > 0 {
				groups = append(groups, fmt.Sprintf("%s (%d)", g, count[g]))
			}
		}
		switch len(groups) {
		case 0:
		case 1:
			parts = append(parts, groups[0])
		default:
			parts = append(parts, strings.Join(groups, " and ")+" at once")
		}
	}
	return strings.Join(parts, ", then ") + "; a critical step's failure stops the rest, any other failure is collected"
}

// withinBudget splits importers into those whose tests the table says take at most
// ImporterBudgetSeconds, or that it does not name, and the others, named with their times.
func withinBudget(importers []string, times map[string]GoTime) (kept, slow []string) {
	for _, p := range importers {
		t, ok := times[shortPath(p)]
		if ok && t.Seconds > ImporterBudgetSeconds {
			slow = append(slow, fmt.Sprintf("%s (%.0f s)", shortPath(p), t.Seconds))
			continue
		}
		kept = append(kept, p)
	}
	return kept, slow
}

// targeted adds what targeted runs beyond smoke.
func targeted(b planner, in Inputs, c change, changed []string) {
	byName := map[string]Crate{}
	for _, cr := range in.Crates {
		byName[cr.Name] = cr
	}
	// Each declared feature of a changed crate, linted on its own, as cargo metadata lists them.
	var unlinted []string
	for _, name := range changed {
		for _, feature := range byName[name].Features {
			if why, ok := unlintedFeatures[name+"/"+feature]; ok {
				unlinted = append(unlinted, name+"/"+feature+" ("+why+")")
				continue
			}
			b.add(Step{Group: Rust, Why: "lint " + name + " with its " + feature + " feature",
				Args: []string{"cargo", "clippy", "-p", name, "--features", feature, "--all-targets", "--locked", "--", "-D", "warnings"}})
		}
	}
	if len(unlinted) > 0 {
		b.say("Features: not linted: %s", strings.Join(unlinted, "; "))
	}
	goChanged := len(c.packages) > 0 || len(c.goAll) > 0
	// The other operating system's build of every Go package: the Mac's on Linux, Linux's on a
	// Mac. vet type-checks the files of that GOOS, which go build here never compiles.
	if goChanged {
		other := "darwin"
		if in.GOOS == "darwin" {
			other = "linux"
		}
		b.say("Go: go vet ./... for GOOS=%s too, whose files this host never compiles; go-boundary, which stops the rest on a failure", other)
		b.add(Step{Group: Go, Critical: true, Concurrent: true, Why: "every Go package is classified and imports only what its class allows", Args: []string{"make", "go-boundary"}})
		for _, mod := range GoModules {
			b.add(Step{Group: Go, Concurrent: true, Dir: mod.Dir, Why: "vet every package in " + mod.Dir + " for " + other, Env: []string{"GOOS=" + other}, Args: []string{"go", "vet", "./..."}})
		}
	}
	var sweep, kill, live, makes, gatesRun []string
	sweepAll, killAll, gates, gatesAll := false, false, false, false
	var why []string // what reaches the sweep files
	place := func(t Target, who string) {
		sweepAll = sweepAll || slices.Contains(t.Sweep, All)
		killAll = killAll || slices.Contains(t.Kill, All)
		sweep = union(sweep, without(t.Sweep, All))
		kill = union(kill, without(t.Kill, All))
		live = union(live, t.Live)
		makes = union(makes, t.Make)
		if t.Gates {
			gates = true
			if len(t.GatesRun) == 0 || slices.Contains(t.GatesRun, All) {
				gatesAll = true
			} else {
				gatesRun = union(gatesRun, t.GatesRun)
			}
		}
		for _, args := range t.Tests {
			flags, testArgs := rustTestArgs(args)
			b.add(Step{Group: Rust, Why: who + ": " + t.Why, Args: RustTestCommand(nil, flags, testArgs)})
		}
		if len(t.Sweep) > 0 {
			why = append(why, who)
		}
	}
	closure := daemonClosure(in.Crates)
	byCrate := map[string]Crate{}
	for _, cr := range in.Crates {
		byCrate[cr.Name] = cr
	}
	for _, name := range changed {
		t := crateTargets[name]
		// forged-rust runs some crates' own tests too (ForgedRustRuns).
		t.Gates = t.Gates || closure[name] || runsTestsOf(ForgedRustRuns, name)
		switch ok, why := testsOnly(in, byCrate[name], c.crateFiles[name]); {
		case ok:
			// The crate's own tests run, as smoke runs them, with its map's extra tests and
			// make targets. The sweep's binaries do not build from the folder. A gate is left
			// out only when it cannot execute a file there: one that runs none of the crate's
			// test targets (LiveRuns, ForgedRustRuns) runs binaries that do not build from it.
			t.Sweep = nil
			t.Live = slices.DeleteFunc(slices.Clone(t.Live), func(g string) bool { return !runsTestsOf(gateRuns(g), name) })
			if !runsTestsOf(gateRuns(killGate), name) {
				t.Kill = nil
			}
			t.Gates = runsTestsOf(ForgedRustRuns, name)
			kept := slices.Clone(t.Live)
			if len(t.Kill) > 0 {
				kept = append(kept, "the kill gate")
			}
			if t.Gates {
				kept = append(kept, "swd-rust")
			}
			gatesSaid := "and no gate runs its tests"
			if len(kept) > 0 {
				gatesSaid = "and the gates that run its tests stay: " + listed(kept)
			}
			b.say("Sweep: not run for %s: the change is confined to %s/tests/, which by the dep-info no build unit but its own integration tests reads, so the sweep's binaries do not build from it; %s", name, byCrate[name].Dir, gatesSaid)
		case why != "":
			b.say("%s: its change is confined to its tests/, but %s: it reaches what its map says", name, why)
		}
		place(t, name)
	}
	bundleMatrix(b, changed)
	for _, name := range sortedRules(c.rules) {
		place(rulesByName[name].target, name)
	}
	if len(c.scenarios) > 0 {
		sweep = union(sweep, c.scenarios)
		why = append(why, "scenario files "+listed(c.scenarios))
	}
	lockOnly := slices.Equal(c.workspace, []string{"Cargo.lock"})
	switch {
	case lockOnly && in.Lock != nil:
		hadGates := gates
		lockReach(b, in, &sweepAll, &killAll, &gates, &why)
		if gates && !hadGates {
			gatesAll = true
		}
	case len(c.workspace) > 0:
		sweepAll, killAll, gates, gatesAll = true, true, true, true
		why = append(why, "the workspace files")
		if lockOnly && in.LockWhy != "" {
			b.say("Cargo.lock: not narrowed: %s", in.LockWhy)
		}
		b.say("Workspace files changed (%s): every crate's tests, the whole sweep, the gates and the whole kill gate", listed(c.workspace))
		b.add(Step{Group: Rust, Why: "every crate's tests", Args: RustTestCommand(nil, []string{"--workspace"}, nil)})
		if slices.Contains(c.workspace, "clippy.toml") {
			makes = union(makes, []string{"lint-planted"})
		}
	}
	// The boundary policy against the crates' dependencies, whenever a crate or a workspace
	// file changed: a failure stops the rest.
	if len(changed) > 0 || len(c.workspace) > 0 {
		makes = union(makes, []string{"rust-boundary"})
	}
	if len(c.unplaced) > 0 {
		sweepAll, killAll = true, true
		why = append(why, "the unplaced files")
		b.say("Unplaced: the map in tools/internal/checktier/targets.go does not place %s: the whole sweep and the whole kill gate", listed(c.unplaced))
	}
	// The sweep runs in last, after the Rust and Go halves, since nextest spreads its file tests
	// over every core.
	switch {
	case sweepAll:
		// The whole sweep is held to its floor and its files as rust-sweep holds it: each file's
		// test writes its counts to a fresh folder, and sweep_total reads them after. The three
		// steps are a chain, so the total does not run on reports the file tests did not write.
		b.say("Sweep: every scenario file, which %s reach, then sweep_total, which holds the floor of distinct boundaries", listed(why))
		reports := "SOMEWHERE_SWEEP_REPORTS=" + SweepReports
		b.add(Step{Group: Last, Chain: sweepChain, Why: "a fresh folder for the sweep's reports", Args: []string{"rm", "-rf", SweepReports}})
		b.add(Step{Group: Last, Chain: sweepChain, Env: []string{reports}, Why: "the crash sweep over every scenario file",
			Args: RustTestCommand([]string{"sw-scenario"}, []string{"--features", "faults", "--test", "sweep"}, []string{"sweep"})})
		b.add(Step{Group: Last, Chain: sweepChain, Env: []string{reports}, Why: "the whole sweep's floor and files, from the reports",
			Args: RustTestCommand([]string{"sw-scenario"}, []string{"--features", "faults", "--test", "sweep"}, []string{"--ignored", "--exact", "sweep_total"})})
	case len(sweep) > 0:
		sort.Slice(sweep, func(i, j int) bool { return scenarioOrder(sweep[i]) < scenarioOrder(sweep[j]) })
		b.say("Sweep: %s, the files %s reach", listed(sweep), listed(why))
		// Each file is a test of its own, sweep_file_s3 for S3: a partial sweep runs those tests
		// alone, each held to no failure, and the ignored sweep_total that holds the floor and
		// writes the scorecard does not run.
		tests := []string{"--exact"}
		for _, s := range sweep {
			tests = append(tests, "sweep_file_"+strings.ToLower(s))
		}
		b.add(Step{Group: Last, Why: "the crash sweep over the files the change reaches",
			Args: RustTestCommand([]string{"sw-scenario"}, []string{"--features", "faults", "--test", "sweep"}, tests)})
	default:
		b.say("Sweep: none: no scenario file runs the code the change touches")
	}
	if len(c.goAll) > 0 {
		for _, mod := range GoModules {
			b.add(Step{Group: Go, Concurrent: true, Dir: mod.Dir, Why: "every Go package's tests in " + mod.Dir + ", the unchanged ones from the cache", Args: []string{"go", "test", "./..."}})
		}
	}
	if len(c.docs) > 0 {
		makes = union(makes, []string{"doc-links", "spellcheck"})
	}
	if who := namesReach(in, c, changed); len(who) > 0 {
		b.say("Names: make names-check, since %s reach forged's registry or the generated capability names", listed(who))
		makes = union(makes, []string{"names-check"})
	} else if slices.Contains(makes, "names-check") {
		b.say("Names: make names-check, for the generated capability names")
	}
	if gates {
		env := []string{"SOMEWHERE_HARNESS_PROFILE=dev"}
		if !gatesAll && len(gatesRun) > 0 {
			regex := strings.Join(gatesRun, "|")
			env = append(env, "SOMEWHERE_GATES_RUN="+regex)
			b.say("Gates: dev swd with scoped Go gates (%d patterns): SOMEWHERE_HARNESS_PROFILE=dev make swd-rust", len(gatesRun))
		} else {
			b.say("Gates: dev swd with all Go gates: SOMEWHERE_HARNESS_PROFILE=dev make swd-rust")
		}
		b.add(Step{Group: Last, Env: env, Why: "make swd-rust", Args: []string{"make", "swd-rust"}})
	} else {
		b.say("Gates: none: the change reaches neither forged, nor a family, nor the gates")
	}
	for _, target := range makes {
		if target == "rust-boundary" {
			b.add(Step{Group: Rust, Critical: true, Why: "make rust-boundary: the crates' dependencies against boundary.toml", Args: []string{"make", target}})
			continue
		}
		b.add(Step{Group: Last, Why: "make " + target, Args: []string{"make", target}})
	}
	tsProviderConform(b, in, c)
	scorecardLines(b, in, c, changed, closure)
	p := b.p
	switch {
	case killAll:
		p.Suggest = append(p.Suggest, "SOMEWHERE_DOCKER_LIVE=1 make live-docker-kill")
	case len(kill) > 0:
		sort.Slice(kill, func(i, j int) bool {
			return slices.Index(KillScenarios, kill[i]) < slices.Index(KillScenarios, kill[j])
		})
		p.Suggest = append(p.Suggest, "SOMEWHERE_DOCKER_LIVE=1 SOMEWHERE_DOCKER_KILL_ONLY="+strings.Join(kill, ",")+" make live-docker-kill")
	}
	p.Suggest = append(p.Suggest, live...)
	if len(p.Suggest) == 0 {
		b.say("Live gates: none reach the change")
	} else {
		b.say("Live gates: not run; each needs the owner's permission, and the kill gate resumes the scenarios that passed before")
	}
}

// bundleMatrix runs sw-conform's bundle conformance matrix when a changed crate is one it
// exercises (bundleMatrixCrates). A changed sw-conform runs it with the crate's own tests.
func bundleMatrix(b planner, changed []string) {
	if slices.Contains(changed, "sw-conform") {
		return
	}
	who := slices.DeleteFunc(slices.Clone(changed), func(n string) bool { return !slices.Contains(bundleMatrixCrates, n) })
	if len(who) == 0 {
		return
	}
	b.say("Bundle matrix: %s reach the bundle conformance matrix: sw-conform's bundle_conformance_matrix over every Bundle Protocol 2 surface, about 1 s", listed(who))
	b.add(Step{Group: Rust, Why: "the bundle conformance matrix: host faults and pack behaviour across every role surface",
		Args: RustTestCommand(nil, bundleMatrixRun, nil)})
}

// namesReach names what in the change reaches the generated capability names: a changed crate
// forged builds from, whose registrations the registry prints, the workspace files, the
// catalogue the registry is printed over, and the generator's and the Go constants' packages.
// The forge-names crate is placed by the map.
func namesReach(in Inputs, c change, changed []string) []string {
	registry := closureOf(in.Crates, []string{"swd"})
	var who []string
	for _, name := range changed {
		if registry[name] {
			who = append(who, name)
		}
	}
	if len(c.workspace) > 0 {
		who = append(who, "the workspace files")
	}
	if slices.Contains(in.Changed, namesCatalogue) {
		who = append(who, namesCatalogue)
	}
	for _, p := range namesPackages {
		if c.packages[p] {
			who = append(who, shortPath(p))
		}
	}
	return who
}

// astGrepTest is the test of tools/scripts/ast-grep.sh.
const astGrepTest = "tools/scripts/ast-grep_test.sh"

// astGrepInput says whether a changed path is the structural rules' script, its test, their
// configuration or a rule or its planted cases.
func astGrepInput(p string) bool {
	return p == "tools/scripts/ast-grep.sh" || p == astGrepTest || p == "sgconfig.yml" || strings.HasPrefix(p, "lint/ast-grep")
}

// runtimeInstallTest is the test of tools/scripts/runtime-d-install.sh.
const runtimeInstallTest = "tools/scripts/runtime-d-install_test.sh"

// runtimeInstallInput says whether a changed path is the runtime install script or its test.
func runtimeInstallInput(p string) bool {
	return p == "tools/scripts/runtime-d-install.sh" || p == runtimeInstallTest
}

// pairedShellTests returns the sorted list of existing paired <stem>_test.sh scripts under
// tools/scripts/ whose script or test changed, excluding astGrepTest and runtimeInstallTest
// which have their own steps.
func pairedShellTests(in Inputs) []string {
	if in.Exists == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range in.Changed {
		if !strings.HasPrefix(p, "tools/scripts/") || !strings.HasSuffix(p, ".sh") {
			continue
		}
		testPath := p
		if !strings.HasSuffix(p, "_test.sh") {
			testPath = strings.TrimSuffix(p, ".sh") + "_test.sh"
		}
		if testPath == astGrepTest || testPath == runtimeInstallTest || seen[testPath] {
			continue
		}
		if in.Exists(testPath) {
			seen[testPath] = true
			out = append(out, testPath)
		}
	}
	sort.Strings(out)
	return out
}

// AstGrepCache is the folder, relative to the repository root and ignored by git, of the list of
// tracked files that passed the structural rules, which smoke's ast-grep step reads and writes.
const AstGrepCache = "tools/bin/ast-grep-cache"

// GoCompileDir is the folder, relative to each Go module root and ignored by git, that smoke's
// compile step links every Go command into.
const GoCompileDir = "bin/compile/"

// SweepReports is the folder, relative to the repository root, where a whole sweep's file
// tests write their counts for sweep_total; sweep.rs reads a relative path from the root.
const SweepReports = "target/sweep-reports"

// sweepChain is the chain of a whole sweep's steps.
const sweepChain = "sweep"

// scorecardChain is the chain of the scorecard steps: the file is started, measured into and
// checked, and a step that fails skips those after it.
const scorecardChain = "scorecard"

// scorecardLines adds the scorecard lines a change can move without a load-sensitive run:
// the scripted evaluation's measures, such as eval.payload_bytes, and the descriptor counts,
// such as quality.descriptors.without_prerequisites. Each is measured when the change reaches
// what it measures, into a fresh file that is then checked against the thresholds. The file
// holds no latency, so it is checked without --complete.
func scorecardLines(b planner, in Inputs, c change, changed []string, closure map[string]bool) {
	var daemon []string
	for _, name := range changed {
		if closure[name] {
			daemon = append(daemon, name)
		}
	}
	if len(c.workspace) > 0 {
		daemon = append(daemon, "the workspace files")
	}
	byPath := map[string]Package{}
	for _, p := range in.Packages {
		byPath[p.Path] = p
	}
	// reach names what reaches the roots: the daemon's changed crates, the changed Go packages
	// the roots build from or their tests import, and the scorecard's own files.
	reach := func(roots []string) []string {
		who := append([]string{}, daemon...)
		graph := map[string]bool{}
		for _, root := range roots {
			graph[root] = true
			for _, d := range append(append([]string{}, byPath[root].Deps...), byPath[root].Imports...) {
				graph[d] = true
			}
		}
		var pkgs []string
		for _, p := range sortedKeys(c.packages) {
			if graph[p] {
				pkgs = append(pkgs, p)
			}
		}
		who = append(who, shortPaths(pkgs)...)
		for _, file := range in.Changed {
			if strings.HasPrefix(file, scorecardFiles) {
				who = append(who, file)
			}
		}
		return who
	}
	eval, descriptors := reach(evalRoots), reach(descriptorRoots)
	if len(eval) == 0 && len(descriptors) == 0 {
		b.say("Scorecard: none: the change reaches neither the scripted evaluation nor the descriptor counts")
		return
	}
	step := func(why string, args ...string) {
		b.add(Step{Group: Last, Chain: scorecardChain, Why: why, Args: args})
	}
	step("start the scorecard file the next steps write", "rm", "-f", scorecardFile)
	if len(eval) > 0 {
		b.say("Scorecard: make eval-quick, which %s reach", listed(eval))
		step("the scripted evaluation's measures", "make", "eval-quick", "SCORECARD="+scorecardFile)
	}
	if len(descriptors) > 0 {
		b.say("Scorecard: the descriptor counts, which %s reach", listed(descriptors))
		step("the descriptor counts", "make", "descriptor-counts", "SCORECARD="+scorecardFile)
	}
	b.say("Scorecard: those lines are checked against their limits, without --complete, since the latencies are p7-quick's; a step that fails skips those after it")
	step("check those scorecard lines against their limits", "make", "scorecard-check", "SCORECARD="+scorecardFile)
}

// unlintedFeatures are the declared features, as crate/feature, that targeted does not lint,
// each with the reason it prints. Every other feature of a changed crate is linted on its
// own, so a new feature is linted the day it is added.
var unlintedFeatures = map[string]string{}

func clippy(goos string, crates []string) []string {
	args := []string{"cargo", "clippy", "--locked", "--all-targets"}
	if len(crates) == 0 {
		args = append(args, "--workspace")
		if goos == "darwin" {
			args = append(args, "--exclude", "sw-guestd")
		}
	} else {
		args = append(args, packageFlags(crates)...)
	}
	return append(args, "--", "-D", "warnings")
}

func packageFlags(crates []string) []string {
	var out []string
	for _, c := range crates {
		out = append(out, "-p", c)
	}
	return out
}

// reverseDependantsOf are the crates that directly or transitively depend on a changed one
// to build (normal dependencies), and are not changed themselves.
func reverseDependantsOf(crates []Crate, changed map[string]bool) []string {
	rev := map[string][]string{}
	for _, c := range crates {
		for _, d := range c.Deps {
			if d != c.Name {
				rev[d] = append(rev[d], c.Name)
			}
		}
	}
	seen := map[string]bool{}
	var queue []string
	for name := range changed {
		seen[name] = true
		queue = append(queue, name)
	}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range rev[cur] {
			if !seen[next] {
				seen[next] = true
				out = append(out, next)
				queue = append(queue, next)
			}
		}
	}
	sort.Strings(out)
	return out
}

// transitiveImportersOf are the Go packages that directly or transitively import any changed
// package (in their code or tests), and are not changed themselves.
func transitiveImportersOf(packages []Package, changed map[string]bool) []string {
	rev := map[string][]string{}
	for _, p := range packages {
		for _, imp := range p.Imports {
			if imp != p.Path {
				rev[imp] = append(rev[imp], p.Path)
			}
		}
	}
	seen := map[string]bool{}
	var queue []string
	for name := range changed {
		seen[name] = true
		queue = append(queue, name)
	}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range rev[cur] {
			if !seen[next] {
				seen[next] = true
				out = append(out, next)
				queue = append(queue, next)
			}
		}
	}
	sort.Strings(out)
	return out
}

// dependantsOf are the crates that depend directly on a changed one, to build or to test,
// and are not changed themselves.
func dependantsOf(crates []Crate, changed map[string]bool) []string {
	var out []string
	for _, c := range crates {
		if changed[c.Name] {
			continue
		}
		for _, d := range append(append([]string{}, c.Deps...), c.DevDeps...) {
			if changed[d] && d != c.Name {
				out = append(out, c.Name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// daemonClosure is every crate forged, the Docker bundle or the broker builds from: a change
// to any of them changes what the gates run against.
func daemonClosure(crates []Crate) map[string]bool {
	return closureOf(crates, []string{"swd", "sw-provider-docker", "sw-broker"})
}

// importersOf are the packages that import a changed one, in their code or their tests,
// and are not changed themselves.
func importersOf(packages []Package, changed map[string]bool) []string {
	var out []string
	for _, p := range packages {
		if changed[p.Path] {
			continue
		}
		for _, i := range p.Imports {
			if changed[i] {
				out = append(out, p.Path)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// GoModule describes one Go module in this repository.
type GoModule struct {
	Dir  string
	Path string
}

const (
	cliModule     = "github.com/fairly-certain/somewhere/clients/cli"
	runtimeModule = "github.com/fairly-certain/somewhere/runtime"
	toolsModule   = "github.com/fairly-certain/somewhere/tools"
)

// golangciLintChain serializes multiple golangci-lint steps with each other (avoiding
// lint-cache contention and memory spikes) while allowing them to run concurrently with
// go vet and go test steps.
const golangciLintChain = "golangci-lint"

// GoModules lists all Go modules in deterministic order.
var GoModules = []GoModule{
	{Dir: "clients/cli", Path: cliModule},
	{Dir: "runtime", Path: runtimeModule},
	{Dir: "tools", Path: toolsModule},
}

// goModuleDependants maps each Go module directory to itself and every other Go module that
// depends on it (verified against go.mod replace/require edges by TestGoModuleDependantsMatchesGoMod).
var goModuleDependants = map[string][]string{
	"clients/cli": {"clients/cli", "runtime", "tools"},
	"runtime":     {"runtime"},
	"tools":       {"tools"},
}

func goModuleDir(file string) string {
	for _, mod := range GoModules {
		if strings.HasPrefix(file, mod.Dir+"/") {
			return mod.Dir
		}
	}
	return ""
}

func changedGoModuleDirs(goAll []string) []string {
	hit := map[string]bool{}
	for _, mod := range GoModules {
		if slices.Contains(goAll, mod.Dir+"/go.mod") || slices.Contains(goAll, mod.Dir+"/go.sum") {
			hit[mod.Dir] = true
			if mod.Dir == "clients/cli" {
				// Both runtime and tools depend on clients/cli.
				for _, m := range GoModules {
					hit[m.Dir] = true
				}
			}
		}
	}
	var out []string
	for _, mod := range GoModules {
		if hit[mod.Dir] {
			out = append(out, mod.Dir)
		}
	}
	return out
}

func golangciConfig(modDir string) string {
	depth := strings.Count(modDir, "/") + 1
	return strings.Repeat("../", depth) + ".golangci.yml"
}

type modulePackages struct {
	Mod  GoModule
	Rels []string
}

func groupByModule(paths []string) []modulePackages {
	byMod := map[string][]string{}
	for _, p := range paths {
		for _, mod := range GoModules {
			if p == mod.Path {
				byMod[mod.Dir] = append(byMod[mod.Dir], ".")
				break
			}
			if rel, ok := strings.CutPrefix(p, mod.Path+"/"); ok {
				byMod[mod.Dir] = append(byMod[mod.Dir], "./"+rel)
				break
			}
		}
	}
	var out []modulePackages
	for _, mod := range GoModules {
		if rels := byMod[mod.Dir]; len(rels) > 0 {
			out = append(out, modulePackages{Mod: mod, Rels: rels})
		}
	}
	return out
}

func shortPaths(paths []string) []string {
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		out = append(out, shortPath(p))
	}
	return out
}

func existing(in Inputs, files []string) []string {
	var out []string
	for _, f := range files {
		if in.Exists == nil || in.Exists(f) {
			out = append(out, f)
		}
	}
	return out
}

func union(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}

func without(a []string, x string) []string {
	return slices.DeleteFunc(append([]string{}, a...), func(y string) bool { return y == x })
}

// scenarioOrder sorts S2 before S10.
func scenarioOrder(name string) int {
	var n int
	if _, err := fmt.Sscanf(name, "S%d", &n); err != nil {
		return 1 << 20
	}
	return n
}
