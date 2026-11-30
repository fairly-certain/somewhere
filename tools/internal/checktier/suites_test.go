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

// makeTargets reads a make file's rules: each target's prerequisites and recipe lines.
func makeTargets(t *testing.T, file string) (prereqs map[string][]string, recipes map[string][]string) {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(repositoryRoot(), file)) // #nosec G304 -- the checkout's own make file.
	if err != nil {
		t.Fatal(err)
	}
	prereqs, recipes = map[string][]string{}, map[string][]string{}
	rule := regexp.MustCompile(`^([A-Za-z0-9_.-]+):([^=].*)?$`)
	current := ""
	lines := strings.Split(string(text), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		// A recipe line continued with a backslash is one command.
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + strings.TrimSpace(lines[i])
		}
		switch {
		case strings.HasPrefix(line, "\t") && current != "":
			recipes[current] = append(recipes[current], line)
		case rule.MatchString(line):
			m := rule.FindStringSubmatch(line)
			current = m[1]
			prereqs[current] = strings.Fields(m[2])
		case strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#"):
		default:
			current = ""
		}
	}
	return prereqs, recipes
}

// cargoTestRun is a recipe's cargo test -p CRATE [--test NAME] run.
var (
	cargoTestRun = regexp.MustCompile(`cargo test -p ([a-z0-9-]+)([^|;&]*)`)
	testTarget   = regexp.MustCompile(`--test ([a-z0-9_]+)`)
)

func runsOf(recipe []string) []TestRun {
	var out []TestRun
	for _, line := range recipe {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, m := range cargoTestRun.FindAllStringSubmatch(line, -1) {
			run := TestRun{Crate: m[1]}
			if tm := testTarget.FindStringSubmatch(m[2]); tm != nil {
				run.Test = tm[1]
			}
			out = append(out, run)
		}
	}
	return out
}

// LiveRuns is every live gate's Rust test runs, read from cli/mk/live.mk with each
// prerequisite's, so a new cargo test in a live gate is a narrowing's to know.
func TestLiveRunsAreTheLiveGatesCargoTests(t *testing.T) {
	prereqs, recipes := makeTargets(t, "tools/mk/live.mk")
	var walk func(string, map[string]bool) []TestRun
	walk = func(target string, seen map[string]bool) []TestRun {
		if seen[target] {
			return nil
		}
		seen[target] = true
		runs := runsOf(recipes[target])
		for _, p := range prereqs[target] {
			runs = append(runs, walk(p, seen)...)
		}
		return runs
	}
	got := map[string][]TestRun{}
	for target := range recipes {
		if !strings.HasPrefix(target, "live-") {
			continue
		}
		if runs := walk(target, map[string]bool{}); len(runs) > 0 {
			got[target] = runs
		}
	}
	if !reflect.DeepEqual(got, LiveRuns) {
		t.Errorf("cli/mk/live.mk's cargo test runs by gate are %v; LiveRuns says %v", got, LiveRuns)
	}
	// Every gate a Live entry or the kill suggestion names is a live.mk target or the Mac gate.
	for name, target := range crateTargets {
		for _, gate := range append(slices.Clone(target.Live), killGate) {
			if gate == MacGate {
				continue
			}
			m := liveTarget.FindStringSubmatch(gate)
			if m == nil || recipes[m[1]] == nil {
				t.Errorf("%s names %q, which is not a live gate of cli/mk/live.mk", name, gate)
			}
		}
	}
}

// ForgedRustRuns is what swd-rust runs of the crates' tests: swd-rust-gates' cargo test
// runs in cli/mk/gates.mk and the harness's own tests, landqueue's harnessTest.
func TestForgedRustRunsAreTheGatesCargoTests(t *testing.T) {
	prereqs, recipes := makeTargets(t, "tools/mk/gates.mk")
	if !slices.ContainsFunc(recipes["swd-rust"], func(l string) bool { return strings.Contains(l, "swd-rust-gates") }) {
		t.Fatalf("swd-rust does not run swd-rust-gates: %v %v", prereqs["swd-rust"], recipes["swd-rust"])
	}
	got := append(runsOf(recipes["swd-rust"]), runsOf(recipes["swd-rust-gates"])...)
	harness, err := os.ReadFile(filepath.Join(repositoryRoot(), "tools", "internal", "landqueue", "harness_key.go")) // #nosec G304 -- the checkout's own source.
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(harness), `var harnessTest = []string{"test", "-p", "swd", "--locked", "--features", "harness"}`) {
		t.Fatal("landqueue's harnessTest is no longer cargo test -p swd --features harness: say what the harness runs in ForgedRustRuns")
	}
	got = append([]TestRun{{Crate: "swd"}}, got...)
	if !reflect.DeepEqual(got, ForgedRustRuns) {
		t.Errorf("swd-rust runs %v; ForgedRustRuns says %v", got, ForgedRustRuns)
	}
}

// Each Go package swd-rust-gates tests against the harness is placed by a rule that runs
// swd-rust, so a change to it runs its harness tests in targeted, which skip without the
// harness: cmd/forge-eval's ran nowhere from 9 November to 18 November 2026.
func TestTheGoPackagesForgedRustTestsReachForgedRust(t *testing.T) {
	_, recipes := makeTargets(t, "tools/mk/gates.mk")
	var packages []string
	for _, line := range recipes["swd-rust-gates"] {
		fields := strings.Fields(line)
		if i := slices.Index(fields, "test"); i > 0 && (fields[i-1] == "$(GO)" || (i >= 3 && fields[i-3] == "$(GO)" && fields[i-2] == "-C")) {
			for _, f := range fields[i+1:] {
				if strings.HasPrefix(f, "./") {
					packages = append(packages, strings.TrimSuffix(strings.TrimPrefix(f, "./"), "/"))
				}
			}
		}
	}
	if !slices.Contains(packages, "internal/gates") || !slices.Contains(packages, "cmd/sw-eval") {
		t.Fatalf("swd-rust-gates tests %v; want internal/gates and cmd/sw-eval among them", packages)
	}
	for _, pkg := range packages {
		file := "tools/" + pkg + "/x_test.go"
		if r, ok := ruleFor(file); !ok || !r.target.Gates {
			t.Errorf("swd-rust-gates tests ./%s/, but no rule that runs swd-rust places %s", pkg, file)
		}
	}
}
