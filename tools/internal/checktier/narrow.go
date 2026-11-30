package checktier

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// targeted's narrowings (development-loop-plan.md, phase 7). Each leaves out work only when
// Cargo's own data shows the change cannot reach it, says so in the plan, and runs everything
// when that data is missing: a change confined to a crate's tests/ (dep-info), and a change
// to Cargo.lock alone (the lock file and the resolve of cargo metadata).

// The sweep's crate, and the crates of the binaries the kill gate and forged-rust run.
const sweepCrate = "sw-scenario"

var gateRoots = []string{"swd", "sw-provider-docker", "sw-broker"}

// DepInfo is what Cargo's dep-info files, the .d files rustc writes beside each build unit
// under target/debug/build/<package>/<hash>/out, say each unit read.
//
// It is what the last build left, read before this tier's cargo check runs, so testsOnly
// trusts it only when every unit it needs has a .d at least as new as its crate's newest
// manifest, build script and src/ file: a reader of tests/ added to a crate's code since the
// last build then refuses the narrowing. Each unit is held to its own crate's files, since a
// change rebuilds only the crates that build from it. What dep-info cannot show, a build script's or a test's
// reads at run time and an include behind a feature the last build did not turn on, the
// static guard in narrow_test.go refuses in the sources (TestNoCodeReadsAnotherCratesTests).
type DepInfo struct {
	// Units maps "package/unit", such as forge-kernel/forge_kernel for the library or
	// forge-scenario/sweep for a test, to the text of its .d files.
	Units map[string]string
	// Built is each unit's newest .d file's modification time.
	Built map[string]time.Time
	// Sources is, by crate, the newest modification time of its Cargo.toml, build.rs and src/
	// files.
	Sources map[string]time.Time
}

// unitName is a target's unit name: Cargo writes dashes as underscores.
func unitName(target string) string { return strings.ReplaceAll(target, "-", "_") }

// withDev is the crates the roots' tests build from: each root, its development dependencies,
// and every crate those build from.
func withDev(crates []Crate, roots []string) map[string]bool {
	byName := map[string]Crate{}
	for _, c := range crates {
		byName[c.Name] = c
	}
	start := slices.Clone(roots)
	for _, r := range roots {
		start = append(start, byName[r].DevDeps...)
	}
	return closureOf(crates, start)
}

// testsOnly says whether the change to crate, files, is confined to its tests/ folder and
// Cargo's dep-info shows that no build unit but crate's own integration tests reads a file
// there, so the sweep's, the kill gate's and the gates' binaries are what they were. why says
// why not when files are all under tests/ and the dep-info cannot show it; it is empty when
// the change is not confined to tests/. The sweep's own crate, whose tests are the sweep, is
// never narrowed.
func testsOnly(in Inputs, crate Crate, files []string) (ok bool, why string) {
	folder := crate.Dir + "/tests/"
	for _, f := range files {
		if !strings.HasPrefix(f, folder) {
			return false, ""
		}
	}
	if len(files) == 0 || crate.Name == sweepCrate {
		return false, ""
	}
	if in.DepInfo == nil || len(in.DepInfo.Units) == 0 {
		return false, "no dep-info under target/debug/build shows what builds from it"
	}
	needed := withDev(in.Crates, append([]string{sweepCrate}, gateRoots...))
	// Every library and every test target of those crates that cargo check builds without a
	// feature, and the sweep's test.
	units := []string{sweepCrate + "/sweep"}
	for _, c := range in.Crates {
		if !needed[c.Name] {
			continue
		}
		if c.Lib {
			units = append(units, c.Name+"/"+unitName(c.Name))
		}
		for _, tt := range c.Tests {
			if len(tt.RequiredFeatures) == 0 {
				units = append(units, c.Name+"/"+unitName(tt.Name))
			}
		}
	}
	var missing, stale []string
	for _, u := range units {
		if _, ok := in.DepInfo.Units[u]; !ok {
			missing = append(missing, u)
		} else if crate, _, _ := strings.Cut(u, "/"); in.DepInfo.Built[u].Before(in.DepInfo.Sources[crate]) {
			stale = append(stale, u)
		}
	}
	switch {
	case len(missing) > 0:
		sort.Strings(missing)
		return false, "no dep-info for " + listed(missing) + ", so nothing shows what they build from"
	case len(stale) > 0:
		sort.Strings(stale)
		return false, "the dep-info of " + listed(stale) + " is older than its crate's newest manifest, build script or src/ file"
	}
	own := map[string]bool{}
	for _, t := range crate.Tests {
		own[crate.Name+"/"+unitName(t.Name)] = true
	}
	// Any root: a dep-info that sccache served from another checkout names that checkout's
	// paths.
	mark := "/" + folder
	for _, unit := range slices.Sorted(maps.Keys(in.DepInfo.Units)) {
		if !own[unit] && strings.Contains(in.DepInfo.Units[unit], mark) {
			return false, "the dep-info of " + unit + " names a file under " + folder
		}
	}
	return true, ""
}

// LockChange is a change to Cargo.lock, read from the lock file at the base and now and from
// the resolve of cargo metadata --all-features, every platform's and every feature's
// dependencies, a superset of any one build's.
type LockChange struct {
	// Changed are the packages, "name version source", whose entry is new or differs from the
	// base's: its checksum, or its dependencies, which a workspace member's entry lists too.
	Changed []string
	// Graph is each package's dependencies in the resolve.
	Graph map[string][]LockDep
	// Members maps each workspace member's name to its package.
	Members map[string]string
}

// LockDep is one dependency edge of the resolve and its kinds.
type LockDep struct {
	Pkg              string
	Normal, Dev, Bld bool
}

// lockEntry is one [[package]] of Cargo.lock.
type lockEntry struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Checksum     string   `toml:"checksum"`
	Dependencies []string `toml:"dependencies"`
}

// lockKey names a package as LockChange does.
func lockKey(name, version, source string) string { return name + " " + version + " " + source }

// DiffLock answers the packages whose Cargo.lock entries differ between base and now, or an
// error when either does not parse or the lock's own version differs.
func DiffLock(base, now string) ([]string, error) {
	read := func(text string) (int, map[string]string, error) {
		var lock struct {
			Version  int         `toml:"version"`
			Packages []lockEntry `toml:"package"`
		}
		if _, err := toml.Decode(text, &lock); err != nil {
			return 0, nil, err
		}
		out := map[string]string{}
		for _, p := range lock.Packages {
			deps := slices.Clone(p.Dependencies)
			sort.Strings(deps)
			out[lockKey(p.Name, p.Version, p.Source)] = p.Checksum + "\n" + strings.Join(deps, "\n")
		}
		return lock.Version, out, nil
	}
	bv, b, err := read(base)
	if err != nil {
		return nil, fmt.Errorf("the base's Cargo.lock: %w", err)
	}
	nv, n, err := read(now)
	if err != nil {
		return nil, fmt.Errorf("the checkout's Cargo.lock: %w", err)
	}
	if bv != nv {
		return nil, fmt.Errorf("the lock file's version changed from %d to %d", bv, nv)
	}
	var changed []string
	for k, v := range n {
		if old, ok := b[k]; !ok || old != v {
			changed = append(changed, k)
		}
	}
	sort.Strings(changed)
	return changed, nil
}

// ParseResolve reads the resolve of cargo metadata --format-version 1 --all-features.
func ParseResolve(data []byte) (graph map[string][]LockDep, members map[string]string, err error) {
	var meta struct {
		Packages []struct {
			ID      string  `json:"id"`
			Name    string  `json:"name"`
			Version string  `json:"version"`
			Source  *string `json:"source"`
		} `json:"packages"`
		WorkspaceMembers []string `json:"workspace_members"`
		Resolve          *struct {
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
	if err := json.Unmarshal(data, &meta); err != nil {
		return nil, nil, fmt.Errorf("cargo metadata: %w", err)
	}
	if meta.Resolve == nil {
		return nil, nil, fmt.Errorf("cargo metadata: no resolve")
	}
	key := map[string]string{}
	name := map[string]string{}
	for _, p := range meta.Packages {
		source := ""
		if p.Source != nil {
			source = *p.Source
		}
		key[p.ID] = lockKey(p.Name, p.Version, source)
		name[p.ID] = p.Name
	}
	members = map[string]string{}
	for _, id := range meta.WorkspaceMembers {
		members[name[id]] = key[id]
	}
	graph = map[string][]LockDep{}
	for _, n := range meta.Resolve.Nodes {
		var deps []LockDep
		for _, d := range n.Deps {
			edge := LockDep{Pkg: key[d.Pkg]}
			for _, k := range d.DepKinds {
				switch {
				case k.Kind == nil:
					edge.Normal = true
				case *k.Kind == "dev":
					edge.Dev = true
				default:
					edge.Bld = true
				}
			}
			deps = append(deps, edge)
		}
		graph[key[n.ID]] = deps
	}
	return graph, members, nil
}

// reaches says whether a changed package is in member's build: the member, its dependencies
// and build dependencies followed to the end, and, with dev, its own development dependencies
// too, which only its own tests build.
func (l *LockChange) reaches(member string, dev bool) bool {
	root, ok := l.Members[member]
	if !ok {
		// A crate the resolve does not know: assume it is reached.
		return true
	}
	changed := map[string]bool{}
	for _, c := range l.Changed {
		changed[c] = true
	}
	seen := map[string]bool{root: true}
	queue := []string{root}
	for i := 0; i < len(queue); i++ {
		pkg := queue[i]
		if changed[pkg] {
			return true
		}
		for _, d := range l.Graph[pkg] {
			built := d.Normal || d.Bld || (dev && pkg == root && d.Dev)
			if seen[d.Pkg] || !built {
				continue
			}
			seen[d.Pkg] = true
			queue = append(queue, d.Pkg)
		}
	}
	return false
}

// lockReach places a change to Cargo.lock alone by what its changed packages reach in the
// resolve: the tests of each crate whose build or tests build from one, the whole sweep when
// a crate of SweepCrates does, the whole kill gate when a crate of gateRoots does, and
// forged-rust when those or a crate whose tests it runs (ForgedRustRuns) do.
func lockReach(b planner, in Inputs, sweepAll, killAll, gates *bool, why *[]string) {
	l := in.Lock
	var tested []string
	for _, c := range in.Crates {
		if l.reaches(c.Name, true) {
			tested = append(tested, c.Name)
		}
	}
	sort.Strings(tested)
	b.say("Cargo.lock alone changed: %d packages differ from the base's (%s); by the resolve of cargo metadata --all-features, they reach the builds or tests of %s",
		len(l.Changed), listed(l.Changed), listed(tested))
	if len(tested) > 0 {
		b.add(Step{Group: Rust, Why: "the tests of the crates the changed packages reach", Args: RustTestCommand(tested, nil, nil)})
	}
	// Each set is read with development edges at each crate, a superset of what its test
	// binaries link, and a crate this workspace does not have builds nothing.
	reachesAny := func(roots []string) bool {
		for _, root := range roots {
			if slices.ContainsFunc(in.Crates, func(c Crate) bool { return c.Name == root }) && l.reaches(root, true) {
				return true
			}
		}
		return false
	}
	var forgedRust []string
	for _, r := range ForgedRustRuns {
		forgedRust = append(forgedRust, r.Crate)
	}
	switch {
	case reachesAny(SweepCrates):
		*sweepAll = true
		*why = append(*why, "Cargo.lock")
	default:
		b.say("Sweep: not run for Cargo.lock: no changed package is in the build or tests of %s", listed(SweepCrates))
	}
	// The kill gate runs the gates' binaries and forge-provider-docker's live test.
	if reachesAny(gateRoots) {
		*killAll = true
	}
	*gates = *gates || reachesAny(gateRoots) || reachesAny(forgedRust)
}

// SweepCrates are the crates whose code or tests the sweep's binaries are built from: the
// sweep's own crate and the kernel, the store, the power-loss VFS and the fake provider it
// runs on.
var SweepCrates = []string{sweepCrate, "sw-kernel", "sw-kernel-types", "sw-policy", "sw-store", "sw-power-loss", "sw-provider-fake"}

// TestsChanged says whether a changed path is under a crate's tests/ folder: targeted then
// reads the dep-info for testsOnly.
func TestsChanged(crates []Crate, changed []string) bool {
	for _, f := range changed {
		for _, c := range crates {
			if strings.HasPrefix(f, c.Dir+"/tests/") {
				return true
			}
		}
	}
	return false
}
