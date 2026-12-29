package checktier

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The structural test of development-loop-plan.md, phase 2: every integration test target of
// every workspace crate, every declared Cargo feature and every live test file is reached by
// a tier, a cli/Makefile target or the map in targets.go, or is named below with the reason
// it is not. A new one that is in neither fails here the day it is added.

// unreachedTests are the test targets, as crate/target, that no tier and no make target runs.
var unreachedTests = map[string]string{}

// unreachedLiveFiles are the live test files, relative to the repository root, whose live
// switch no make target and no live gate the map names sets.
var unreachedLiveFiles = map[string]string{
	// It checks documents captured from a real forge in SOMEWHERE_CONTRACT_LIVE_DIR, and no gate
	// captures them: it is run by hand after a capture.
	"clients/cli/pkg/contract/contracttest/live_test.go": "run by hand over documents captured from a real forge",
}

// liveSwitch is an environment variable that turns a live test on, such as SOMEWHERE_DOCKER_LIVE.
var liveSwitch = regexp.MustCompile(`SOMEWHERE_\w*LIVE\w*`)

// featureName is a feature named in a cfg predicate, feature = "faults", spaced or not.
var featureName = regexp.MustCompile(`feature\s*=\s*"([^"]+)"`)

// fileGates are the features a test file's own inner cfg attributes at its top name, such as
// #![cfg(feature = "faults")] or #![cfg(all(feature="faults", unix))]: the comments and inner
// attributes before its first item. A feature under not() or any() is taken as required too,
// which can only ask for a run the file does not need.
func fileGates(text string) []string {
	var out []string
	i := 0
	for i < len(text) {
		rest := text[i:]
		switch trimmed := strings.TrimLeft(rest, " \t\r\n"); {
		case len(trimmed) < len(rest):
			i += len(rest) - len(trimmed)
		case strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				return out
			}
			i += end
		case strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest, "*/")
			if end < 0 {
				return out
			}
			i += end + 2
		case strings.HasPrefix(rest, "#!"):
			open := strings.TrimLeft(rest[2:], " \t")
			if !strings.HasPrefix(open, "[") {
				return out
			}
			start := len(rest) - len(open)
			depth, end := 0, -1
			for j := start; j < len(rest) && end < 0; j++ {
				switch rest[j] {
				case '[':
					depth++
				case ']':
					if depth--; depth == 0 {
						end = j
					}
				}
			}
			if end < 0 {
				return out
			}
			body := strings.TrimSpace(rest[start+1 : end])
			if after, ok := strings.CutPrefix(body, "cfg"); ok && strings.HasPrefix(strings.TrimSpace(after), "(") {
				for _, m := range featureName.FindAllStringSubmatch(body, -1) {
					out = append(out, m[1])
				}
			}
			i += end + 1
		default:
			return out
		}
	}
	return out
}

// emptyReasons are the keys of an exception list that give no reason.
func emptyReasons(list map[string]string) []string {
	var out []string
	for key, why := range list {
		if strings.TrimSpace(why) == "" {
			out = append(out, key)
		}
	}
	return out
}

// Every exception names its reason.
func TestEveryExceptionGivesAReason(t *testing.T) {
	for name, list := range map[string]map[string]string{
		"unreachedTests": unreachedTests, "unreachedLiveFiles": unreachedLiveFiles, "unlintedFeatures": unlintedFeatures,
	} {
		if empty := emptyReasons(list); len(empty) > 0 {
			t.Errorf("%s gives no reason for %v", name, empty)
		}
	}
	if got := emptyReasons(map[string]string{"a": "why", "b": " "}); !slices.Equal(got, []string{"b"}) {
		t.Errorf("an empty reason is not found: %v", got)
	}
}

// A file gate is read however it is spaced or nested, and only from the file's top.
func TestFileGatesReadEveryFeatureOfTheTopCfg(t *testing.T) {
	for text, want := range map[string][]string{
		"#![cfg(feature = \"faults\")]\nuse x;\n":                               {"faults"},
		"#![cfg(feature=\"faults\")]\n":                                         {"faults"},
		"//! The suite.\n\n#![cfg(all(feature = \"faults\", unix))]\nfn f() {}": {"faults"},
		"/* a */ #! [cfg(all(feature = \"a\", feature = \"b\"))]\n":             {"a", "b"},
		"#![allow(dead_code)]\n#![cfg(\n    feature = \"planted\"\n)]\n":        {"planted"},
		"use x;\n#![cfg(feature = \"late\")]\n":                                 nil,
		"#[cfg(feature = \"item\")]\nfn f() {}\n":                               nil,
		"// #![cfg(feature = \"commented\")]\n":                                 nil,
	} {
		if got := fileGates(text); !slices.Equal(got, want) {
			t.Errorf("fileGates(%q) = %v, want %v", text, got, want)
		}
	}
}

// cargoRun is one cargo test command: the packages it selects, its features and its --test
// targets.
type cargoRun struct {
	from      string
	workspace bool
	packages  []string
	features  []string
	tests     []string
	libOnly   bool
}

// parseCargoTest reads the arguments after cargo test, up to --.
func parseCargoTest(from string, args []string) cargoRun {
	r := cargoRun{from: from}
	for i := 0; i < len(args); i++ {
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch a := args[i]; {
		case a == "--":
			return r
		case a == "--workspace" || a == "--all":
			r.workspace = true
		case a == "-p" || a == "--package":
			r.packages = append(r.packages, next())
		case a == "--features" || a == "-F":
			r.features = append(r.features, strings.Split(next(), ",")...)
		case strings.HasPrefix(a, "--features="):
			r.features = append(r.features, strings.Split(strings.TrimPrefix(a, "--features="), ",")...)
		case a == "--test":
			r.tests = append(r.tests, next())
		case a == "--lib":
			r.libOnly = true
		}
	}
	return r
}

// reaches says whether the run builds and runs target of crate with features on. A live
// target needs a run that names it: the crate's plain test run skips it.
func (r cargoRun) reaches(crate string, target TestTarget, features []string, live bool) bool {
	if r.libOnly || (!r.workspace && !slices.Contains(r.packages, crate)) {
		return false
	}
	if len(r.tests) > 0 && !slices.Contains(r.tests, target.Name) || len(r.tests) == 0 && live {
		return false
	}
	for _, f := range features {
		if !slices.Contains(r.features, f) && !slices.Contains(r.features, crate+"/"+f) {
			return false
		}
	}
	return true
}

func repositoryRoot() string { return filepath.Join("..", "..", "..") }

func workspaceCrates(t *testing.T) []Crate {
	t.Helper()
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo is not on PATH, so the workspace's targets cannot be listed")
	}
	root, err := filepath.Abs(repositoryRoot())
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), "cargo", "metadata", "--format-version", "1", "--no-deps", "--locked", "--offline")
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("cargo metadata: %v: %s", err, stderr.String())
	}
	crates, err := ParseMetadata(root, stdout.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return crates
}

// makeRecipes are the text of cli/Makefile and the files it includes from cli/mk, and their
// cargo test commands.
func makeRecipes(t *testing.T) (string, []cargoRun) {
	t.Helper()
	root := repositoryRoot()
	included, err := filepath.Glob(filepath.Join(root, "tools", "mk", "*.mk"))
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	var runs []cargoRun
	for _, path := range append([]string{filepath.Join(root, "Makefile")}, included...) {
		text, err := os.ReadFile(path) // #nosec G304 -- the checkout's own make files.
		if err != nil {
			t.Fatal(err)
		}
		name, _ := filepath.Rel(root, path)
		all.Write(text)
		all.WriteString("\n")
		runs = append(runs, recipeRuns(filepath.ToSlash(name), string(text))...)
	}
	return all.String(), runs
}

// recipeRuns are the cargo test commands of a make file's recipe lines, direct or through
// cli/scripts/rust-test.sh, those that start with a tab and are not a shell comment. A make
// comment that names a command runs nothing.
func recipeRuns(name, text string) []cargoRun {
	var runs []cargoRun
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "\t") || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		_, rest, ok := strings.Cut(line, "cargo test")
		if !ok {
			// The Rust test runner's script takes cargo test's arguments.
			_, rest, ok = strings.Cut(line, "rust-test.sh")
		}
		if !ok {
			continue
		}
		for _, stop := range []string{";", "&&", "||", "|", ">", "2>"} {
			rest, _, _ = strings.Cut(rest, stop)
		}
		runs = append(runs, parseCargoTest(name+": "+strings.TrimSpace(line), strings.Fields(strings.ReplaceAll(rest, "'", ""))))
	}
	return runs
}

// Only a recipe line is a run.
func TestOnlyARecipeLineIsARun(t *testing.T) {
	text := "# cargo test -p x --features y\nx:\n\tcd .. && cargo test -p a --locked\n\t# cargo test -p b\nvar := cargo test -p c\n"
	runs := recipeRuns("cli/Makefile", text)
	if len(runs) != 1 || !slices.Equal(runs[0].packages, []string{"a"}) {
		t.Errorf("the runs of %q: %+v", text, runs)
	}
}

// tierRuns are the cargo test commands the two tiers run for a change to each crate, and
// those the rules of targets.go name.
func tierRuns(crates []Crate) []cargoRun {
	var runs []cargoRun
	for _, c := range crates {
		for _, tier := range []Tier{Smoke, Targeted} {
			p := Choose(tier, Inputs{Base: "base", Changed: []string{c.Dir + "/src/lib.rs"}, Crates: crates, GOOS: "linux"})
			for _, s := range p.Steps {
				if len(s.Args) > len(rustTestPrefix) && slices.Equal(s.Args[:len(rustTestPrefix)], rustTestPrefix) {
					runs = append(runs, parseCargoTest(string(tier)+" for "+c.Name, s.Args[len(rustTestPrefix):]))
				}
			}
		}
	}
	for _, r := range rules {
		for _, args := range r.target.Tests {
			runs = append(runs, parseCargoTest("targeted for "+r.name, args))
		}
	}
	return runs
}

// Every integration test target runs in some tier or make target, with the features its
// manifest requires and its file gates on, and a live one in a run that names it.
func TestEveryTestTargetIsReached(t *testing.T) {
	crates := workspaceCrates(t)
	_, makeRuns := makeRecipes(t)
	runs := append(tierRuns(crates), makeRuns...)
	seen := map[string]bool{}
	for _, c := range crates {
		for _, target := range c.Tests {
			key := c.Name + "/" + target.Name
			seen[key] = true
			text, err := os.ReadFile(filepath.Join(repositoryRoot(), target.Path)) // #nosec G304 -- a test target's root file.
			if err != nil {
				t.Fatal(err)
			}
			features := slices.Clone(target.RequiredFeatures)
			features = append(features, fileGates(string(text))...)
			live := liveSwitch.Match(text)
			reached := slices.ContainsFunc(runs, func(r cargoRun) bool { return r.reaches(c.Name, target, features, live) })
			_, excepted := unreachedTests[key]
			switch {
			case !reached && !excepted:
				what := "no tier and no make target runs it"
				if len(features) > 0 {
					what += " with the features " + strings.Join(features, ", ")
				}
				if live {
					what += " by name, as a live test needs"
				}
				t.Errorf("%s (%s): %s: add it to a make target or the map in targets.go, or to unreachedTests with the reason", key, target.Path, what)
			case reached && excepted:
				t.Errorf("%s is reached now: remove it from unreachedTests", key)
			}
		}
	}
	for key := range unreachedTests {
		if !seen[key] {
			t.Errorf("unreachedTests names %s, which is no test target", key)
		}
	}
}

// Every declared feature of every crate is linted by targeted when the crate changes, or is
// named in unlintedFeatures with its reason.
func TestEveryFeatureIsLinted(t *testing.T) {
	crates := workspaceCrates(t)
	declared := map[string]bool{}
	for _, c := range crates {
		p := Choose(Targeted, Inputs{Base: "base", Changed: []string{c.Dir + "/src/lib.rs"}, Crates: crates, GOOS: "linux"})
		for _, f := range c.Features {
			key := c.Name + "/" + f
			declared[key] = true
			linted := slices.ContainsFunc(p.Steps, func(s Step) bool {
				return slices.Equal(s.Args[:min(len(s.Args), 5)], []string{"cargo", "clippy", "-p", c.Name, "--features"}) && s.Args[5] == f
			})
			if why, excepted := unlintedFeatures[key]; !linted && (!excepted || strings.TrimSpace(why) == "") {
				t.Errorf("targeted does not lint %s and unlintedFeatures gives no reason", key)
			}
		}
	}
	for key := range unlintedFeatures {
		if !declared[key] {
			t.Errorf("unlintedFeatures names %s, which no crate declares", key)
		}
	}
}

// Every live Go test file, live*_test.go, has its live switch set by a make target or named in
// a live gate of the map, or is named in unreachedLiveFiles with the reason.
func TestEveryLiveGoFileIsReached(t *testing.T) {
	makefile, _ := makeRecipes(t)
	var suggested []string
	for _, target := range crateTargets {
		suggested = append(suggested, target.Live...)
	}
	for _, r := range rules {
		suggested = append(suggested, r.target.Live...)
	}
	root := repositoryRoot()
	seen := map[string]bool{}
	for _, mod := range GoModules {
		err := filepath.WalkDir(filepath.Join(root, mod.Dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() && (name == "testdata" || name == "bin" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasPrefix(name, "live") || !strings.HasSuffix(name, "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			seen[rel] = true
			text, err := os.ReadFile(path) // #nosec G304 -- a test file of the repository.
			if err != nil {
				return err
			}
			var unset []string
			for _, s := range liveSwitch.FindAllString(string(text), -1) {
				set := strings.Contains(makefile, s) || slices.ContainsFunc(suggested, func(l string) bool { return strings.Contains(l, s) })
				if !set && !slices.Contains(unset, s) {
					unset = append(unset, s)
				}
			}
			_, excepted := unreachedLiveFiles[rel]
			switch {
			case len(unset) > 0 && !excepted:
				t.Errorf("%s: no make target sets %s and no live gate of the map names it: add one, or add the file to unreachedLiveFiles with the reason", rel, strings.Join(unset, ", "))
			case len(unset) == 0 && excepted:
				t.Errorf("%s is reached now: remove it from unreachedLiveFiles", rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for file := range unreachedLiveFiles {
		if !seen[file] {
			t.Errorf("unreachedLiveFiles names %s, which is no live test file", file)
		}
	}
}

// The parser and the rule, on commands shaped like cli/Makefile's.
func TestACargoTestCommandReachesTheTargetsItSelects(t *testing.T) {
	plain := TestTarget{Name: "family"}
	for _, c := range []struct {
		args     string
		crate    string
		features []string
		live     bool
		want     bool
	}{
		{"-p sw-family-pools --locked", "sw-family-pools", nil, false, true},
		{"-p sw-family-pools --locked", "sw-family-pools", []string{"planted"}, false, false},
		{"-p sw-family-pools --features planted --locked", "sw-family-pools", []string{"planted"}, false, true},
		{"-p swd -p sw-store --features swd/harness --locked", "swd", []string{"harness"}, false, true},
		{"-p swd -p sw-store --features swd/harness --locked", "sw-store", []string{"harness"}, false, false},
		{"--workspace $(RUST_WORKSPACE_EXCLUDE) --locked", "sw-kernel", nil, false, true},
		{"--locked --lib -p sw-family-pools", "sw-family-pools", nil, false, false},
		{"-p sw-family-pools --locked --test family -- --ignored x", "sw-family-pools", nil, true, true},
		{"-p sw-family-pools --locked", "sw-family-pools", nil, true, false},
		{"-p sw-family-pools --locked --test other", "sw-family-pools", nil, false, false},
	} {
		got := parseCargoTest("test", strings.Fields(c.args)).reaches(c.crate, plain, c.features, c.live)
		if got != c.want {
			t.Errorf("cargo test %s reaches %s with %v, live %v: %v, want %v", c.args, c.crate, c.features, c.live, got, c.want)
		}
	}
}

// make smoke and targeted exec a built forge-checks: under go run, a SIGTERM to make's
// child ends go run and leaves forge-checks and its steps running.
func TestTheTiersExecTheirBinary(t *testing.T) {
	makefile, _ := makeRecipes(t)
	lines := strings.Split(makefile, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "smoke targeted:") {
			continue
		}
		var recipe []string
		for _, r := range lines[i+1:] {
			if !strings.HasPrefix(r, "\t") {
				break
			}
			recipe = append(recipe, r)
		}
		text := strings.Join(recipe, "\n")
		if (!strings.Contains(text, `exec "$(TOOLS_CARGO_TARGET_DIR)/debug/sw-checks" $@`) && !strings.Contains(text, "exec tools/bin/sw-checks $@")) ||
			strings.Contains(text, "cargo run") || strings.Contains(text, "go run") || strings.Contains(text, "$(GO) run") {
			t.Errorf("the smoke and targeted recipe does not exec the built sw-checks:\n%s", text)
		}
		return
	}
	t.Fatal("cli/Makefile has no smoke targeted: rule")
}

// make pre-push, the full local gate, runs the structural rules, as smoke and both
// hooks do.
func TestThePrePushTargetRunsTheStructuralRules(t *testing.T) {
	makefile, _ := makeRecipes(t)
	for _, line := range strings.Split(makefile, "\n") {
		if prerequisites, ok := strings.CutPrefix(line, "pre-push:"); ok {
			// A target-specific variable, such as the harness's profile, is not the rule.
			if strings.Contains(prerequisites, "=") {
				continue
			}
			if !slices.Contains(strings.Fields(prerequisites), "ast-grep") {
				t.Errorf("make pre-push does not run ast-grep: %s", line)
			}
			return
		}
	}
	t.Fatal("cli/Makefile has no pre-push target")
}
