package checktier

import (
	"regexp"
	"slices"
)

// What the gates execute of the crates' own tests, as data, so that a narrowing leaves out a
// gate only when the gate cannot execute the changed file. structure_test.go holds each list
// equal to the make targets and the harness build it describes.

// TestRun is one cargo test run of a crate's tests: Test names the integration test target,
// or is empty for all of the crate's tests.
type TestRun struct {
	Crate string
	Test  string
}

// ForgedRustRuns are the Rust test runs make swd-rust executes: the harness's own
// tests, cargo test -p forged --features harness (landqueue's harnessTest), and the three runs
// of forged-rust-gates in cli/mk/gates.mk, the last the --check-store row against the
// optimised forged the harness names. Its Go run, go test ./internal/gates/, executes
// the binaries the harness builds, from gateRoots.
var ForgedRustRuns = []TestRun{
	{Crate: "swd"},
	{Crate: "sw-scenario", Test: "statechart"},
	{Crate: "sw-client-core", Test: "client_fixtures"},
	{Crate: "swd", Test: "harness"},
}

// MacGate names the Mac gate in a Live entry: the Mac jobs run every test of the crates with
// macOS code, such as sw-provider-apple's #[cfg(target_os = "macos")] live module.
const MacGate = "the Mac gate, on the Mac"

// LiveRuns are, by live gate, the Rust test runs it executes, its prerequisites' included
// (cli/mk/live.mk). The other live gates run go test ./internal/gates/ against the built
// binaries and no crate's test target.
var LiveRuns = map[string][]TestRun{
	"live-docker":      {{Crate: "sw-provider-docker", Test: "live"}},
	"live-docker-kill": {{Crate: "sw-provider-docker", Test: "live"}},
}

// macRuns are the Mac gate's runs: every test of sw-provider-apple.
var macRuns = []TestRun{{Crate: "sw-provider-apple"}}

var liveTarget = regexp.MustCompile(`make (live-[a-z0-9-]+)`)

// gateRuns are the test runs of a Live entry or a kill gate suggestion.
func gateRuns(gate string) []TestRun {
	if gate == MacGate {
		return macRuns
	}
	if m := liveTarget.FindStringSubmatch(gate); m != nil {
		return LiveRuns[m[1]]
	}
	return nil
}

// runsTestsOf says whether one of runs executes a test of crate.
func runsTestsOf(runs []TestRun, crate string) bool {
	return slices.ContainsFunc(runs, func(r TestRun) bool { return r.Crate == crate })
}

// killGate is the Docker kill gate, which every kill suggestion runs, scenarios or not.
const killGate = "make live-docker-kill"
