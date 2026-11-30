package checktier

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// depInfoOf is a dep-info with a unit for the library of every crate the sweep and the gates
// build from, and the sweep's test, each naming its own src/, and extra units as given.
func depInfoOf(extra map[string]string) *DepInfo {
	units := map[string]string{"sw-scenario/sweep": "/r/testing/scenario/tests/sweep.rs\n",
		"sw-kernel/identity": "/r/core/kernel/tests/identity.rs\n"}
	for name := range withDev(testCrates, append([]string{sweepCrate}, gateRoots...)) {
		for _, c := range testCrates {
			if c.Name == name && c.Lib {
				units[name+"/"+unitName(name)] = "/r/" + c.Dir + "/src/lib.rs\n"
			}
		}
	}
	for k, v := range extra {
		units[k] = v
	}
	built := map[string]time.Time{}
	for u := range units {
		built[u] = depInfoTime
	}
	return &DepInfo{Units: units, Built: built, Sources: map[string]time.Time{"sw-kernel": depInfoTime.Add(-time.Hour)}}
}

var depInfoTime = time.Date(2026, 11, 17, 12, 0, 0, 0, time.UTC)

// targetedWith is targeted's plan for changed over testCrates, sw-kernel with its identity
// test target.
func targetedWith(in Inputs, changed ...string) Plan {
	crates := slices.Clone(testCrates)
	for i := range crates {
		if crates[i].Name == "sw-kernel" {
			crates[i].Tests = []TestTarget{{Name: "identity", Path: "core/kernel/tests/identity.rs"}}
		}
	}
	in.Base, in.Changed, in.Crates, in.Packages, in.GOOS = "base", changed, crates, testPackages, "linux"
	in.Tools = Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true}
	return Choose(Targeted, in)
}

// A change confined to sw-kernel's tests/ does not run the sweep, the kill gate or
// swd-rust when the dep-info shows no other unit reads the folder; its own tests still
// run. The planted proof: a change to its src/ selects them all again.
func TestAKernelTestsOnlyChangeRunsNoSweep(t *testing.T) {
	kernelTest := "core/kernel/tests/identity.rs"
	p := targetedWith(Inputs{DepInfo: depInfoOf(map[string]string{"sw-kernel/identity": "/r/core/kernel/tests/identity.rs\n"})}, kernelTest)
	said(t, p, "Sweep: not run for sw-kernel: the change is confined to core/kernel/tests/, which by the dep-info no build unit but its own integration tests reads")
	hasNot(t, p, "--test sweep", "swd-rust")
	has(t, p, "-p sw-kernel")
	if len(p.Suggest) != 0 {
		t.Errorf("a tests-only change names live gates: %v", p.Suggest)
	}
	// Planted: the same change with one source file selects the whole sweep and the gates.
	src := targetedWith(Inputs{DepInfo: depInfoOf(nil)}, kernelTest, "core/kernel/src/kernel.rs")
	has(t, src, "--test sweep", "sweep_total", "make swd-rust")
	if !strings.Contains(strings.Join(src.Suggest, "\n"), "live-docker-kill") {
		t.Errorf("a kernel source change names no kill gate: %v", src.Suggest)
	}
}

// When the dep-info cannot show it, the tests-only change runs what the map says, and the
// plan says why.
func TestATestsOnlyChangeIsNarrowedOnlyOnCargosData(t *testing.T) {
	kernelTest := "core/kernel/tests/identity.rs"
	for name, c := range map[string]struct {
		in  Inputs
		why string
	}{
		"no dep-info":       {Inputs{}, "no dep-info under target/debug/build"},
		"no units":          {Inputs{DepInfo: &DepInfo{Units: map[string]string{}}}, "no dep-info under target/debug/build"},
		"the sweep unbuilt": {Inputs{DepInfo: func() *DepInfo { d := depInfoOf(nil); delete(d.Units, "sw-scenario/sweep"); return d }()}, "no dep-info for sw-scenario/sweep"},
		"a library unbuilt": {Inputs{DepInfo: func() *DepInfo { d := depInfoOf(nil); delete(d.Units, "sw-core/sw_core"); return d }()}, "no dep-info for sw-core/sw_core"},
		"a stale unit": {Inputs{DepInfo: func() *DepInfo {
			d := depInfoOf(nil)
			d.Sources["sw-store"] = depInfoTime.Add(time.Minute)
			return d
		}()}, "the dep-info of sw-store/sw_store is older than its crate's newest manifest, build script or src/ file"},
		"another unit reads it": {Inputs{DepInfo: depInfoOf(map[string]string{"sw-scenario/storage_loss": "/elsewhere/core/kernel/tests/common/mod.rs\n"})},
			"the dep-info of sw-scenario/storage_loss names a file under core/kernel/tests/"},
	} {
		p := targetedWith(c.in, kernelTest)
		has(t, p, "--test sweep", "make swd-rust")
		said(t, p, "sw-kernel: its change is confined to its tests/, but "+c.why)
		if t.Failed() {
			t.Fatalf("case %s", name)
		}
	}
	// The sweep's own tests are the sweep: never narrowed.
	p := targetedWith(Inputs{DepInfo: depInfoOf(nil)}, "testing/scenario/tests/sweep.rs")
	has(t, p, "--test sweep")
	// swd's tests are the harness's: swd-rust still runs.
	p = targetedWith(Inputs{DepInfo: depInfoOf(nil)}, "daemon/swd/tests/serve.rs")
	said(t, p, "Sweep: not run for swd")
	has(t, p, "make swd-rust")
}

// A small resolve: the members, two registry packages, and what reaches them.
func lockOf(changed ...string) *LockChange {
	member := func(n string) string { return lockKey(n, "0.1.0", "") }
	reg := func(n string) string {
		return lockKey(n, "1.0.0", "registry+https://github.com/rust-lang/crates.io-index")
	}
	l := &LockChange{Changed: changed, Members: map[string]string{}, Graph: map[string][]LockDep{}}
	for _, c := range testCrates {
		l.Members[c.Name] = member(c.Name)
		for _, d := range c.Deps {
			l.Graph[member(c.Name)] = append(l.Graph[member(c.Name)], LockDep{Pkg: member(d), Normal: true})
		}
	}
	// sw-digest builds from sha2; sw-family-pools tests with proptest, which sw-store
	// builds from too; sw-client-core builds from uniffi.
	l.Graph[member("sw-digest")] = append(l.Graph[member("sw-digest")], LockDep{Pkg: reg("sha2"), Normal: true})
	l.Graph[member("sw-family-pools")] = append(l.Graph[member("sw-family-pools")], LockDep{Pkg: reg("insta"), Dev: true})
	l.Graph[member("sw-client-core")] = append(l.Graph[member("sw-client-core")], LockDep{Pkg: reg("uniffi"), Normal: true})
	l.Graph[reg("insta")] = []LockDep{{Pkg: reg("similar"), Normal: true}}
	return l
}

func regKey(n string) string {
	return lockKey(n, "1.0.0", "registry+https://github.com/rust-lang/crates.io-index")
}

// Cargo.lock alone: a changed package selects the tests of the crates whose build or tests
// build from it, and the sweep, the kill gate and swd-rust only when their builds do.
func TestACargoLockChangeRunsWhatItsPackagesReach(t *testing.T) {
	// A development dependency of one crate, and what it builds from.
	for _, pkg := range []string{"insta", "similar"} {
		p := targetedWith(Inputs{Lock: lockOf(regKey(pkg))}, "Cargo.lock")
		said(t, p, "Cargo.lock alone changed: 1 packages differ")
		has(t, p, "tools/scripts/rust-test.sh --locked -p sw-family-pools")
		hasNot(t, p, "--workspace --locked", "--test sweep", "swd-rust")
		said(t, p, "Sweep: not run for Cargo.lock: no changed package is in the build or tests of sw-scenario, sw-kernel")
		if len(p.Suggest) != 0 {
			t.Errorf("%s: a dev-dependency bump names live gates: %v", pkg, p.Suggest)
		}
	}
	// A package only the client core builds from: swd-rust runs its client_fixtures test
	// against the harness.
	p := targetedWith(Inputs{Lock: lockOf(regKey("uniffi"))}, "Cargo.lock")
	has(t, p, "-p sw-client-core", "make swd-rust")
	hasNot(t, p, "--test sweep", "-p sw-kernel")
	// Planted: a package the kernel builds from reaches every crate on it, the sweep, the
	// gates and the kill gate.
	p = targetedWith(Inputs{Lock: lockOf(regKey("sha2"))}, "Cargo.lock")
	has(t, p, "-p sw-kernel", "-p swd", "-p sw-scenario", "--test sweep", "sweep_total", "make swd-rust")
	if !strings.Contains(strings.Join(p.Suggest, "\n"), "make live-docker-kill") {
		t.Errorf("a kernel dependency's bump names no kill gate: %v", p.Suggest)
	}
	// A member's own entry, as when it adds a dependency.
	p = targetedWith(Inputs{Lock: lockOf(lockKey("sw-store", "0.1.0", ""))}, "Cargo.lock")
	has(t, p, "--test sweep", "-p sw-store", "-p sw-kernel")
	// No resolve, or another workspace file beside the lock: every crate, the sweep, the gates.
	p = targetedWith(Inputs{LockWhy: "cargo metadata --all-features failed"}, "Cargo.lock")
	said(t, p, "Cargo.lock: not narrowed: cargo metadata --all-features failed")
	has(t, p, "--workspace", "--test sweep", "swd-rust")
	p = targetedWith(Inputs{Lock: lockOf(regKey("insta"))}, "Cargo.lock", "Cargo.toml")
	has(t, p, "--workspace", "--test sweep", "swd-rust")
}

// DiffLock names the entries that are new or differ, and refuses a changed lock version.
func TestDiffLockNamesTheChangedEntries(t *testing.T) {
	base := `version = 4

[[package]]
name = "a"
version = "1.0.0"
source = "registry+x"
checksum = "1"

[[package]]
name = "m"
version = "0.1.0"
dependencies = ["a"]
`
	now := strings.Replace(base, `version = "1.0.0"`, `version = "1.0.1"`, 1)
	now = strings.Replace(now, `checksum = "1"`, `checksum = "2"`, 1)
	now = strings.Replace(now, `dependencies = ["a"]`, `dependencies = ["a", "b"]`, 1)
	got, err := DiffLock(base, now)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a 1.0.1 registry+x", "m 0.1.0 "}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("changed %q, want %q", got, want)
	}
	if got, err := DiffLock(base, base); err != nil || len(got) != 0 {
		t.Errorf("the same lock: %v, %v", got, err)
	}
	if _, err := DiffLock(base, strings.Replace(base, "version = 4", "version = 3", 1)); err == nil {
		t.Error("a changed lock version is not refused")
	}
}

// The exhaustive proof that the Cargo.lock narrowing never errs on the unsafe side: for every
// package of the real resolve, the plan for bumping it alone runs every suite that links it.
// Reachability is walked here again from cargo metadata, apart from LockChange.reaches, with
// development edges at each root.
func TestEveryLockBumpPlansEverySuiteThatLinksIt(t *testing.T) {
	if _, err := exec.LookPath("cargo"); err != nil {
		t.Skip("cargo is not on PATH")
	}
	root, err := filepath.Abs(repositoryRoot())
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), "cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features")
	cmd.Dir, cmd.Stdout, cmd.Stderr = root, &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Skipf("cargo metadata --offline: %v: %s", err, stderr.String())
	}
	var meta struct {
		Packages []struct {
			ID      string  `json:"id"`
			Name    string  `json:"name"`
			Version string  `json:"version"`
			Source  *string `json:"source"`
		} `json:"packages"`
		WorkspaceMembers []string `json:"workspace_members"`
		Resolve          struct {
			Nodes []struct {
				ID   string `json:"id"`
				Deps []struct {
					Pkg      string `json:"pkg"`
					DepKinds []struct {
						Kind *string `json:"kind"`
					} `json:"dep_kinds"`
				} `json:"deps"`
			} `json:"nodes"`
		} `json:"resolve"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &meta); err != nil {
		t.Fatal(err)
	}
	name := map[string]string{}
	for _, p := range meta.Packages {
		name[p.ID] = p.Name
	}
	member := map[string]string{} // name to id
	for _, id := range meta.WorkspaceMembers {
		member[name[id]] = id
	}
	type edge struct {
		to  string
		dev bool // a development edge only
	}
	edges := map[string][]edge{}
	for _, n := range meta.Resolve.Nodes {
		for _, d := range n.Deps {
			dev := true
			for _, k := range d.DepKinds {
				if k.Kind == nil || *k.Kind != "dev" {
					dev = false
				}
			}
			edges[n.ID] = append(edges[n.ID], edge{d.Pkg, dev})
		}
	}
	// links: the ids a crate's build and its own tests link.
	links := map[string]map[string]bool{}
	for m, id := range member {
		seen := map[string]bool{id: true}
		queue := []string{id}
		for i := 0; i < len(queue); i++ {
			for _, e := range edges[queue[i]] {
				if !seen[e.to] && (!e.dev || queue[i] == id) {
					seen[e.to] = true
					queue = append(queue, e.to)
				}
			}
		}
		links[m] = seen
	}
	graph, members, err := ParseResolve(stdout.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	all, err := ParseMetadata(root, stdout.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var crates []Crate
	for _, c := range all {
		if _, ok := member[c.Name]; ok {
			crates = append(crates, c)
		}
	}
	keyOf := map[string]string{}
	for _, p := range meta.Packages {
		source := ""
		if p.Source != nil {
			source = *p.Source
		}
		keyOf[p.ID] = lockKey(p.Name, p.Version, source)
	}
	linksAny := func(id string, crates ...string) bool {
		return slices.ContainsFunc(crates, func(c string) bool { return links[c][id] })
	}
	narrowed := 0
	for _, p := range meta.Packages {
		in := Inputs{Base: "base", Changed: []string{"Cargo.lock"}, Crates: crates, GOOS: "linux",
			Tools: Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true},
			Lock:  &LockChange{Changed: []string{keyOf[p.ID]}, Graph: graph, Members: members}}
		plan := Choose(Targeted, in)
		all := strings.Join(commands(plan), "\n") + "\n"
		for m := range member {
			if links[m][p.ID] && !regexp.MustCompile(`-p `+regexp.QuoteMeta(m)+`[\s]`).MatchString(all) {
				t.Errorf("a bump of %s does not run the tests of %s, which links it", keyOf[p.ID], m)
			}
		}
		if linksAny(p.ID, "sw-scenario", "sw-kernel", "sw-store", "sw-power-loss", "sw-provider-fake") && !strings.Contains(all, "sweep_total") {
			t.Errorf("a bump of %s, which the sweep's binaries link, plans no sweep", keyOf[p.ID])
		}
		if linksAny(p.ID, "swd", "sw-provider-docker", "sw-broker", "sw-scenario", "sw-client-core") && !strings.Contains(all, "make swd-rust") {
			t.Errorf("a bump of %s, which a suite of swd-rust links, plans no swd-rust", keyOf[p.ID])
		}
		if linksAny(p.ID, "swd", "sw-provider-docker", "sw-broker") && !strings.Contains(strings.Join(plan.Suggest, "\n"), "live-docker-kill") {
			t.Errorf("a bump of %s, which the kill gate links, names no kill gate", keyOf[p.ID])
		}
		if !strings.Contains(all, "sweep_total") {
			narrowed++
		}
	}
	t.Logf("%d packages; %d bumps plan no sweep", len(meta.Packages), narrowed)
	if narrowed == 0 {
		t.Error("no bump is narrowed: the test proves nothing about the narrowing")
	}
}

// For a change confined to each crate's tests/, over the real workspace and a dep-info in
// which no unit reads another crate's tests: the sweep is left out, but for the sweep's own
// crate, and a gate stays exactly when it runs one of the crate's test targets. The log is
// the table of what is kept and dropped by crate.
func TestATestsOnlyChangeKeepsEveryGateThatRunsTheCratesTests(t *testing.T) {
	crates := workspaceCrates(t)
	units := map[string]string{sweepCrate + "/sweep": ""}
	for _, c := range crates {
		units[c.Name+"/"+unitName(c.Name)] = ""
		for _, tt := range c.Tests {
			units[c.Name+"/"+unitName(tt.Name)] = ""
		}
	}
	info := &DepInfo{Units: units}
	for _, c := range slices.Sorted(maps.Keys(crateTargets)) {
		var crate Crate
		for _, cr := range crates {
			if cr.Name == c {
				crate = cr
			}
		}
		in := Inputs{Base: "base", Changed: []string{crate.Dir + "/tests/changed.rs"}, Crates: crates, GOOS: "linux",
			Tools: Tools{GolangciLint: "v2", Typos: "1", AstGrep: "0.51.1", Shellcheck: true}, DepInfo: info}
		p := Choose(Targeted, in)
		all := strings.Join(commands(p), "\n")
		suggest := strings.Join(p.Suggest, "\n")
		sweep := strings.Contains(all, "--test sweep")
		gates := strings.Contains(all, "make swd-rust")
		if sweep != (c == sweepCrate) {
			t.Errorf("%s: sweep %t", c, sweep)
		}
		if want := runsTestsOf(ForgedRustRuns, c); gates != want {
			t.Errorf("%s: swd-rust %t, want %t", c, gates, want)
		}
		for _, gate := range crateTargets[c].Live {
			if kept := strings.Contains(suggest, gate); kept != runsTestsOf(gateRuns(gate), c) && c != sweepCrate {
				t.Errorf("%s: %q kept %t", c, gate, kept)
			}
		}
		kill := strings.Contains(suggest, killGate)
		if len(crateTargets[c].Kill) > 0 && c != sweepCrate && kill != runsTestsOf(gateRuns(killGate), c) {
			t.Errorf("%s: the kill gate kept %t", c, kill)
		}
		t.Logf("| %s | sweep %t | swd-rust %t | kill %t | live %q |", c, sweep, gates, kill, p.Suggest)
	}
}

// The kernel's tests/kernel/planted.rs and invariant.rs compile only with faults: a change to
// the kernel, its code or its tests, runs its tests with the feature in both tiers.
func TestAKernelChangeRunsItsFaultsTests(t *testing.T) {
	for _, file := range []string{"core/kernel/src/kernel.rs", "core/kernel/tests/kernel/planted.rs"} {
		for _, tier := range []Tier{Smoke, Targeted} {
			has(t, choose(tier, file), "--features faults -p sw-kernel")
		}
	}
	hasNot(t, choose(Smoke, "core/store/src/lib.rs"), "--features faults -p sw-kernel")
}

// readsTests finds the reads a file names: an include!, include_str! or include_bytes!, a
// #[path], or a join on CARGO_MANIFEST_DIR, each with the string literals of the next lines.
var (
	readSite = regexp.MustCompile(`#\[path|include(_str|_bytes)?!\(|CARGO_MANIFEST_DIR`)
	literal  = regexp.MustCompile(`"([^"\\]*)"`)
)

// The guard that keeps the tests-only narrowing's assumption true where dep-info cannot see:
// no file of a workspace crate names a path into another crate's tests/ by an include, a
// #[path] or a CARGO_MANIFEST_DIR join, and only a crate's own tests/ names its own, so a
// build script, a read at run time or an include behind a feature never reads a tests/ folder
// the narrowing leaves out.
func TestNoCodeReadsAnotherCratesTests(t *testing.T) {
	root := repositoryRoot()
	crates := workspaceCrates(t)
	testsOf := func(path string) string {
		for _, c := range crates {
			if strings.HasPrefix(path, c.Dir+"/tests/") || path == c.Dir+"/tests" {
				return c.Name
			}
		}
		return ""
	}
	files := 0
	for _, c := range crates {
		err := filepath.WalkDir(filepath.Join(root, c.Dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "target" || d.Name() == "node_modules") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(path, ".rs") {
				return nil
			}
			files++
			text, err := os.ReadFile(path) // #nosec G304 -- a source file of the workspace.
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			for _, at := range readSite.FindAllStringIndex(string(text), -1) {
				// The literals after the site; CARGO_MANIFEST_DIR is itself inside one, whose
				// closing quote is skipped, and its joins are from the crate's folder.
				start, base := at[1], filepath.Dir(rel)
				if string(text[at[0]:at[1]]) == "CARGO_MANIFEST_DIR" {
					base = c.Dir
					if start < len(text) && text[start] == '"' {
						start++
					}
				}
				window := string(text[start:min(len(text), start+300)])
				if end := strings.Index(window, ";"); end >= 0 {
					window = window[:end]
				}
				for _, m := range literal.FindAllStringSubmatch(window, -1) {
					if !regexp.MustCompile(`(^|/)tests(/|$)`).MatchString(m[1]) {
						continue
					}
					target := filepath.ToSlash(filepath.Clean(filepath.Join(base, m[1])))
					owner := testsOf(target)
					if owner == "" || owner != c.Name || testsOf(rel) != c.Name {
						t.Errorf("%s names %q (%s): only a crate's own tests/ may read its tests/", rel, m[1], target)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if files < 100 {
		t.Fatalf("read only %d files", files)
	}
}

// A change to the structural rules' script, its test, their configuration or a rule runs the
// script's test in both tiers; another change does not.
func TestAnAstGrepScriptChangeRunsItsTest(t *testing.T) {
	for _, file := range []string{"tools/scripts/ast-grep.sh", "tools/scripts/ast-grep_test.sh", "sgconfig.yml", "lint/ast-grep/rust-time.yml", "lint/ast-grep-tests/rust-time-test.yml"} {
		for _, tier := range []Tier{Smoke, Targeted} {
			has(t, choose(tier, file), "tools/scripts/ast-grep_test.sh")
		}
	}
	hasNot(t, choose(Smoke, "tools/scripts/install.sh"), "ast-grep_test.sh")
	has(t, choose(Smoke, "docs/a.md"), "tools/scripts/ast-grep.sh --cache tools/bin/ast-grep-cache .")
	hasNot(t, choose(Targeted, "docs/a.md"), "--cache")
}

// A change to the runtime install script or its test runs the test in both tiers; another
// script's change does not.
func TestARuntimeInstallScriptChangeRunsItsTest(t *testing.T) {
	for _, file := range []string{"tools/scripts/runtime-d-install.sh", "tools/scripts/runtime-d-install_test.sh"} {
		for _, tier := range []Tier{Smoke, Targeted} {
			has(t, choose(tier, file), "tools/scripts/runtime-d-install_test.sh")
		}
	}
	hasNot(t, choose(Smoke, "tools/scripts/install.sh"), "runtime-d-install_test.sh")
}
