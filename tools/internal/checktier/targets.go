package checktier

import (
	"sort"
	"strings"
)

// The map from what a change touches to what exercises it, for make targeted. Every
// workspace member has an entry, even an empty one, and a test fails on a member without
// one, so a new crate is placed the day it is added. A path no entry and no rule places
// falls back to the whole sweep and the whole kill gate, and the plan says so.

// All in a Target's Sweep or Kill is every scenario file or every kill gate scenario.
const All = "all"

// fixtures is the folder of the crash sweep's scenario files.
const fixtures = "docs/proposals/forge/core-platform/fixtures"

// registers is the folder of the findings and the implementation log. A change to an entry,
// a template or an index runs make registers-lint in both tiers (forge-register).
const registers = "docs/proposals/forge/core-platform"

func registerFile(p string) bool {
	return strings.HasPrefix(p, registers+"/findings/") || strings.HasPrefix(p, registers+"/implementation-log/") ||
		p == registers+"/findings.md" || p == registers+"/implementation-log.md"
}

// KillScenarios are the live Docker kill gate's scenarios, in its order
// (cli/internal/gates/docker_kill_test.go); a gate test holds the two lists equal.
var KillScenarios = []string{
	"create", "restore", "start", "stop", "checkpoint", "delete", "delete-running",
	"revert", "revert-running", "fork", "retire", "pool-reset", "pool-fill",
}

// bundleRows are the kill gate scenarios that stand for the code around the kernel every
// scenario crosses the same way: the daemon's start and recovery, the bundle's process and
// its host. A create is two children, a stop one plain write, and a checkpoint a capture:
// each scenario restarts the daemon and its bundle at every boundary.
var bundleRows = []string{"create", "stop", "checkpoint"}

// Target is what exercises one crate or path.
type Target struct {
	// Why is the reason in a few words.
	Why string
	// Sweep are the crash sweep's scenario files, such as S23, or All.
	Sweep []string
	// Kill are the live Docker kill gate's scenarios, or All.
	Kill []string
	// Tests are more cargo test runs, each its arguments after cargo test --locked.
	Tests [][]string
	// Make are cli/Makefile targets to run.
	Make []string
	// Gates runs make swd-rust. A crate forged, the Docker bundle or the broker
	// builds from runs it whatever its entry says.
	Gates bool
	// GatesRun narrows forged-rust's internal/gates Go test run in targeted to tests matching
	// these regexes (joined with | into SOMEWHERE_GATES_RUN). Empty means all gates run; a change
	// touching any crate with an empty GatesRun runs all gates.
	GatesRun []string
	// Live are the other live gates to name, not run.
	Live []string
}

// The kernel's scenario files run on the kernel, the store and the fake provider: a change
// to any of them reaches every file.
var everyFile = []string{All}

// featureTests are the crates whose own test targets hold files only a feature compiles, and
// that feature: both tiers run the crate's tests with it when the crate changes. The kernel's
// tests/kernel/planted.rs and invariant.rs are #[cfg(feature = "faults")]. The other
// test-only features run in targeted by the map below (planted) or in forged-rust (harness).
var featureTests = map[string][]string{
	"sw-kernel": {"faults"},
}

// wiringCrates are the crates a change to which runs swd's daemon-wiring rows in smoke
// (development-loop-plan.md, phase 7, item G): swd's test target harness, which only the
// harness feature compiles, starts the real swd-harness and swd that Cargo builds for it,
// in about 1 s once they are built. A change that reaches neither crate starts no daemon in
// smoke. Targeted runs the rows in make swd-rust, whose cargo test -p swd
// --features harness holds them, and whose harness key covers sw-harness as swd's
// development dependency.
var wiringCrates = []string{"swd", "sw-harness"}

// wiringRows are the flags of the wiring rows' run.
var wiringRows = []string{"--features", "harness", "--test", "harness"}

// bundleMatrixCrates are the crates a change to which runs sw-conform's bundle conformance
// matrix in targeted (bundle-role-call-resilience-plan.md, Phase 7): the matrix drives every
// Bundle Protocol 2 surface through the bundle host (sw-bundle), the extension host and its
// role registry (sw-extensions) and the matrix's own cases (sw-conformance), and swd wires
// them. About 1 s once built. A change to sw-conform runs the matrix with its own tests.
var bundleMatrixCrates = []string{"sw-bundle", "sw-extensions", "swd", "sw-conformance"}

// surfaceAPICrates are the crates whose change runs `sw-boundary --test api` in smoke so
// public API listing drift in testing/boundary/api/*.txt is caught on every edit (union of
// boundary.toml [api_listing] and core/policy surface crates).
var surfaceAPICrates = []string{
	"sw-kernel-types",
	"sw-kernel",
	"sw-sdk",
	"sw-claims",
	"sw-conditions",
	"sw-policy",
	"sw-core",
	"sw-contract",
	"sw-boundary",
	"sw-client-core",
	"sw-verb",
}

// bundleMatrixRun is the matrix's run: its flags after cargo test --locked.
var bundleMatrixRun = []string{"-p", "sw-conform", "--test", "bundle_conformance_matrix"}

var crateTargets = map[string]Target{
	"sw-kernel": {Why: "the power-loss sweep over the kernel's commits", Sweep: everyFile, Kill: []string{All}, Make: []string{"rust-boundary"},
		Tests: [][]string{{"-p", "sw-scenario", "--features", "faults", "--test", "storage_loss"}}},
	"sw-kernel-types": {Why: "the power-loss sweep over the kernel's commits", Sweep: everyFile, Kill: []string{All}, Make: []string{"rust-boundary"},
		Tests: [][]string{{"-p", "sw-scenario", "--features", "faults", "--test", "storage_loss"}}},
	"sw-policy": {Why: "the power-loss sweep over the kernel's policy decisions", Sweep: everyFile, Kill: []string{All}, Make: []string{"rust-boundary"}},
	"sw-store": {Why: "the power-loss sweep over the store", Sweep: everyFile, Kill: []string{All},
		Tests: [][]string{{"-p", "sw-power-loss"}, {"-p", "sw-scenario", "--features", "faults", "--test", "storage_loss"}}},
	"sw-power-loss": {Why: "the power-loss sweep it cuts power for",
		Tests: [][]string{{"-p", "sw-scenario", "--features", "faults", "--test", "storage_loss"}}},
	"sw-digest":         {Sweep: everyFile, Kill: bundleRows},
	"sw-claims":         {Make: []string{"rust-boundary"}},
	"sw-conditions":     {Make: []string{"rust-boundary"}},
	"sw-family-claims":  {GatesRun: []string{"^TestForgedRustOptimisedBinary"}},
	"sw-family-ingress": {GatesRun: []string{"^TestForgedRustOptimisedBinary"}},
	"sw-family-network": {GatesRun: []string{"^TestForgedRustOptimisedBinary"}},
	"sw-family-work":    {Make: []string{"rust-boundary"}, GatesRun: []string{"^TestForgedRustOptimisedBinary"}},
	"sw-compute":        {Sweep: everyFile, Kill: []string{All}},
	"sw-compose":        {Sweep: everyFile, Kill: []string{All}},
	"sw-provider-fake": {Why: "the conformance suite over the fake kind and its broken variants", Sweep: everyFile,
		Tests: [][]string{{"-p", "sw-provider-fake", "--features", "faults", "--test", "conformance"}}},
	"sw-scenario": {Sweep: everyFile},
	// The scenario world reads only the export's capture name from the machines family: S23.
	"sw-family-machines": {Sweep: []string{"S23"}, Kill: []string{All},
		GatesRun: []string{"^TestForgedServesTheMachines", "^TestTheCLIsWake", "^TestTheCLIsProvision", "^TestAProvision", "^TestACancelOfAProvision", "^TestADelete", "^TestACreateKilled", "^TestTheCLIsUndo", "^TestACancelledCreate", "^TestForgeLogsFollowsAMachinesLog", "^TestForgedRustOptimisedBinary"},
		Live:     []string{"SOMEWHERE_DOCKER_LIVE=1 make live-docker-export"}},
	"sw-family-pools": {Why: "the planted reset that skips the revoke", Kill: []string{"pool-reset", "pool-fill"},
		GatesRun: []string{"^TestForgedRustOptimisedBinary", "^TestForgeDaemonStatus"},
		Tests:    [][]string{{"-p", "sw-family-pools", "--features", "planted"}},
		Live:     []string{"SOMEWHERE_DOCKER_LIVE=1 make live-docker-pool"}},
	"sw-family-access": {Why: "the planted decision that skips the epoch",
		GatesRun: []string{"^TestForgedRustOptimisedBinary", "^TestForgeDaemonStatus"},
		Tests:    [][]string{{"-p", "sw-family-access", "--features", "planted", "--test", "family"}},
		Live:     []string{"SOMEWHERE_DOCKER_LIVE=1 make live-docker-broker"}},
	"sw-broker": {Why: "the planted broker that forwards a guest's credential",
		Tests: [][]string{{"-p", "sw-broker", "--features", "planted", "--test", "broker"}},
		Live:  []string{"SOMEWHERE_DOCKER_LIVE=1 make live-docker-broker"}},
	"sw-extensions": {Why: "the planted start that skips the executable's digest", Kill: bundleRows,
		GatesRun: []string{"^TestACompiledCapabilitysTimeout", "^TestAWedgedCompiledHandler", "^TestADrainingModule", "^TestTheSubprocessHost", "^TestAConnectorThat", "^TestASlowConnector", "^TestABundle", "^TestAnExecutableReplaced", "^TestTheConfirmAsk", "^TestForgedRustOptimisedBinary"},
		Make:     []string{"compat-check"},
		Tests:    [][]string{{"-p", "sw-extensions", "--features", "planted", "--test", "security", "--test", "provider"}},
		Live:     []string{"make live-untrusted"}},
	"sw-bundle": {Kill: bundleRows,
		GatesRun: []string{"^TestADockerInstanceServedByItsBundle", "^TestTheSubprocessHost", "^TestABundle", "^TestAnExecutableReplaced", "^TestForgedRustOptimisedBinary"},
		Live:     []string{"make live-untrusted"}},
	"sw-sdk": {Kill: bundleRows, Make: []string{"rust-boundary"},
		GatesRun: []string{"^TestADockerInstanceServedByItsBundle", "^TestTheSubprocessHost", "^TestABundle", "^TestAnExecutableReplaced", "^TestForgedRustOptimisedBinary"},
		Live:     []string{"make live-untrusted"}},
	"sw-provider-docker": {Kill: []string{All},
		GatesRun: []string{"^TestADockerInstanceServedByItsBundle", "^TestForgedRustOptimisedBinary"},
		Live:     []string{"SOMEWHERE_DOCKER_LIVE=1 make live-docker"}},
	"sw-core": {Why: "the step loop under S8's load with a hung listing", Kill: bundleRows, Make: []string{"rust-boundary"},
		Tests: [][]string{{"-p", "sw-core", "--test", "step"}}},
	"swd":          {Kill: bundleRows},
	"sw-harness":   {Why: "the daemon-wiring rows, which forged-rust runs", Gates: true},
	"sw-transport": {},
	"sw-federation": {
		GatesRun: []string{"^TestPair", "^TestRebuildCatalogue", "^TestForgeLogsFollowsAMachineOnTheOtherHost", "^TestARelay", "^TestARunsIntent", "^TestTheWorkflowOwner", "^TestAHungPeer", "^TestForgedRustOptimisedBinary"},
	},
	"sw-family-accounts": {
		GatesRun: []string{"^TestAnAWSLoginRequest", "^TestForgedRustOptimisedBinary"},
	},
	"sw-family-compute": {
		GatesRun: []string{"^TestForgedRustOptimisedBinary", "^TestForgeDaemonStatus"},
	},
	"sw-family-secrets": {
		GatesRun: []string{"^TestForgedRustOptimisedBinary", "^TestForgeDaemonStatus"},
	},
	"sw-family-vpn": {
		GatesRun: []string{"^TestMultiVPNProfileLifecycleAndStatusThroughSwd", "^TestForgedRustOptimisedBinary"},
	},
	"sw-family-workspace": {
		GatesRun: []string{"^TestForgedRustOptimisedBinary", "^TestForgeDaemonStatus"},
	},
	"sw-provider-apple": {Live: []string{"the Mac gate, on the Mac"}},
	"sw-provider-firecracker": {Why: "the published clones the inventory leaves out (F128)",
		Tests: [][]string{{"-p", "sw-provider-firecracker", "--test", "kind", "--", "published_clone_the_runtime_observes"}},
		Live:  []string{"SOMEWHERE_FIRECRACKER_LIVE=1 make live-firecracker-kill"}},
	"sw-provider-hostdir": {},
	"sw-contract":         {Make: []string{"rust-contract-check", "contract-check", "compat-check", "rust-boundary"}, Gates: true},
	"sw-config":           {},
	"sw-contract-gen":     {Make: []string{"rust-contract-check"}},
	"sw-boundary":         {Make: []string{"rust-boundary"}},
	"sw-conform":          {},
	"sw-conformance":      {Kill: bundleRows},
	"sw-client-core":      {Make: []string{"client-core", "compat-check"}},
	// The opt-in iroh WAN bridge and carrier: their own tests run when they change, and swd
	// links the carrier only behind its iroh feature.
	"sw-client-remote":   {},
	"sw-federation-iroh": {},
	"sw-emu-bridge":      {},
	"sw-guestd":          {Make: []string{"guestd-rust"}},
	"sw-guest-protocol":  {Make: []string{"guestd-rust"}},
	// The generated capability-name constants; targeted runs names-check for any change that
	// reaches swd's registry too (namesReach).
	"sw-names": {Make: []string{"names-check"}},
	// The verb standard's adapter: every converted family runs its verbs through it, so its
	// change reaches the whole kill gate as sw-compute's does.
	"sw-verb": {Kill: []string{All}},
	// Rust developer tooling crates under tools/crates/.
	"sw-tools-core":  {},
	"sw-lane":        {},
	"sw-register":    {},
	"sw-scorecard":   {},
	"sw-worktree":    {},
	"sw-land":        {},
	"sw-checks":      {},
	"sw-dev-loop":    {},
	"sw-eval":        {},
	"sw-testcloud":   {},
	"sw-testconn":    {},
	"boundary-drill": {},
	// Rust multicall CLI crates under clients/cli-*.
	"sw-client-cli-core":      {},
	"sw-client-cli-workspace": {},
	"sw-client-cli-compute":   {},
	"sw-client-cli-admin":     {},
	"sw-client-cli-updater":   {},
	"sw-client-cli":           {},
	// Rust Linux host runtime (sw-machined) crates under runtime/crates/.
	"sw-machined-core":    {},
	"sw-machined-guest":   {},
	"sw-machined-store":   {},
	"sw-machined-base":    {},
	"sw-machined-drivers": {},
	"sw-machined-server":  {},
	"sw-machined":         {},
}

// namesPackages are the Go packages that generate or hold the capability-name constants: a
// change to any runs make names-check, as a change to forge-names or a crate forged
// builds its registry from does.
var namesPackages = []string{cliModule + "/pkg/skills/names", cliModule + "/pkg/capability"}

// namesCatalogue is the configuration forged --print-registry reads for the names
// (Makefile, PRINT_REGISTRY): it decides which families the registry prints, so a change
// to it reaches the names though its package, the skills generator's, does not.
const namesCatalogue = "clients/cli/pkg/skills/generate/catalogue.yaml"

// scorecardFile is where targeted collects the scorecard lines it measures, relative to the
// repository root, as make scorecard-local does.
const scorecardFile = "tools/bin/scorecard-local.jsonl"

// evalRoots and descriptorRoots are the Go packages that measure and check the scripted
// evaluation's measures and the descriptor counts: a changed package reaches them when a root
// builds from it or a root's tests import it, by go list. Every crate forged builds from
// reaches both: they read its registry and its tool results. A change under scorecardFiles,
// the thresholds, reaches both too.
var (
	evalRoots       = []string{toolsModule + "/cmd/sw-eval", toolsModule + "/cmd/sw-scorecard"}
	descriptorRoots = []string{cliModule + "/pkg/skills/generate", toolsModule + "/internal/scorecard", toolsModule + "/cmd/sw-scorecard"}
)

const scorecardFiles = "tools/testdata/scorecard/"

// rule places paths outside the crates and the Go packages.
type rule struct {
	name   string
	match  func(path string) bool
	target Target
}

func under(prefix string) func(string) bool {
	return func(p string) bool { return strings.HasPrefix(p, prefix) }
}

func is(name string) func(string) bool { return func(p string) bool { return p == name } }

// rules are tried in order; the first that matches places the path. A Go file is placed by
// its package before these are tried, so tools/internal/gates' rule places only what is not Go.
var rules = []rule{
	{"the gates' kill driver", func(p string) bool {
		return strings.HasPrefix(p, "tools/internal/gates/docker_kill") || strings.HasPrefix(p, "tools/internal/gates/live_")
	}, Target{Kill: []string{All}, Gates: true}},
	{"the gates", under("tools/internal/gates/"), Target{Gates: true}},
	// forged-rust-gates runs cmd/sw-eval's tests against the harness, which run trials of
	// internal/eval's tasks and scripted agent.
	{"the evaluation's harness tests", func(p string) bool {
		return strings.HasPrefix(p, "tools/cmd/sw-eval/") || strings.HasPrefix(p, "tools/internal/eval/")
	}, Target{Gates: true}},
	{"the boundary policy", is("boundary.toml"), Target{Make: []string{"rust-boundary"}}},
	{"the app contract", under("contract/"), Target{Make: []string{"rust-contract-check", "contract-check", "compat-check"}, Gates: true}},
	{"the kernel's fixtures", under(fixtures + "/"), Target{
		Why: "the fixtures' readers", Make: []string{"contract-check"},
		Tests: [][]string{{"-p", "sw-contract", "-p", "sw-transport", "-p", "sw-kernel", "-p", "sw-core", "-p", "sw-client-core"}},
	}},
	{"the spelling exceptions", is("_typos.toml"), Target{Make: []string{"spellcheck"}}},
	// How every Rust test runs: its timeouts, retries and groups.
	{"the Rust test runner's configuration", is(".config/nextest.toml"), Target{
		Why: "how every Rust test runs", Sweep: []string{All}, Tests: [][]string{{"--workspace"}},
	}},
	// The weekly mutants report's configuration: only make mutants-kernel reads it.
	{"the mutants configuration", is(".config/mutants.toml"), Target{}},
	{"the ignore list", is(".gitignore"), Target{}},
	{"the workflows", under(".github/"), Target{Make: []string{"workflow-lint", "workflow-audit"}}},
	// The TLA+ models: TLC checks them, and the statechart test reads their .cfg files' rules.
	// Smoke runs both too (models).
	{modelsRule, func(p string) bool {
		return strings.HasPrefix(p, "spec/") || p == "tools/scripts/statecharts.sh"
	}, Target{
		Why: "the rules the models' .cfg files name", Make: []string{"statecharts"},
		Tests: [][]string{{"-p", "sw-scenario", "--test", "statechart"}},
	}},
	{"Makefile, its included files and the scripts", func(p string) bool {
		return p == "Makefile" || p == ".golangci.yml" || strings.HasPrefix(p, "tools/mk/") || strings.HasPrefix(p, "tools/scripts/")
	}, Target{}},
	{"the documents", func(p string) bool {
		return strings.HasPrefix(p, "docs/") || strings.HasPrefix(p, "skills/") || strings.HasSuffix(p, ".html")
	}, Target{}},
	{"the guest image recipes", under("guest/images/"), Target{Make: []string{"image-lint"}}},
	{"the workload assets and helpers", under("workloads/"), Target{}},
	{"the repo workload manifest", under(".somewhere/"), Target{}},
	{"the fuzz targets", under("fuzz/"), Target{Live: []string{"make rust-fuzz, which is not a gate"}}},
	// The planted proofs read clippy.toml, a workspace file targeted handles itself, and the Rust
	// rules under lint/ast-grep.
	{"the planted proofs of the Rust bans", func(p string) bool {
		return strings.HasPrefix(p, "lint/planted/") || strings.HasPrefix(p, "lint/ast-grep/rust-")
	}, Target{Make: []string{"lint-planted"}}},
	// Both tiers run the rules over the whole tree on every change.
	{"the structural rules", func(p string) bool {
		return p == "sgconfig.yml" || strings.HasPrefix(p, "lint/ast-grep/") || strings.HasPrefix(p, "lint/ast-grep-tests/")
	}, Target{}},
	// TypeScript SDKs, providers, test doubles, JS workspace manifests and declarative blueprints:
	// smoke and targeted run `bun test` on the touched packages and ast-grep checks blueprints/.
	// Rust crates under providers/compute/, sdk/rust/ and testing/ are placed by crateOf before
	// rules run.
	{typescriptRule, func(p string) bool {
		return strings.HasPrefix(p, "clients/ts/") ||
			strings.HasPrefix(p, "sdk/ts/") ||
			strings.HasPrefix(p, "providers/compute/") ||
			strings.HasPrefix(p, "providers/ingress/") ||
			strings.HasPrefix(p, "providers/network/") ||
			strings.HasPrefix(p, "testing/bench/") ||
			strings.HasPrefix(p, "testing/provider-testcloud/") ||
			strings.HasPrefix(p, "blueprints/") ||
			strings.HasPrefix(p, "evals/fixtures/gwr-two-branch/") ||
			p == "package.json" ||
			p == "bun.lock"
	}, Target{}},
}

// modelsRule is the rule of the TLA+ models, which smoke checks as well as targeted.
const modelsRule = "the TLA+ models and their checker"

// typescriptRule is the rule for TypeScript packages and blueprints, which smoke and targeted
// test with Bun when bun is available.
const typescriptRule = "the TypeScript SDKs, providers and blueprints"

func ruleFor(path string) (rule, bool) {
	for _, r := range rules {
		if r.match(path) {
			return r, true
		}
	}
	return rule{}, false
}

var rulesByName = func() map[string]rule {
	out := map[string]rule{}
	for _, r := range rules {
		out[r.name] = r
	}
	return out
}()

// sortedRules are the rules hit, in the rules' order.
func sortedRules(hit map[string][]string) []string {
	var out []string
	for name := range hit {
		out = append(out, name)
	}
	order := map[string]int{}
	for i, r := range rules {
		order[r.name] = i
	}
	sort.Slice(out, func(i, j int) bool { return order[out[i]] < order[out[j]] })
	return out
}
