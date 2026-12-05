package landqueue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// fixtureCrate is a crate of a fixture workspace: "name dir deps dev-deps".
type fixtureCrate struct {
	name, dir string
	deps, dev []string
}

// harnessCrates are a small workspace: the three roots, a kernel they build from, the harness
// crate only forged's tests use, a crate only the kernel's tests use, and crates outside the
// closure.
var harnessCrates = []fixtureCrate{
	{"swd", "daemon/swd", []string{"sw-kernel", "sw-broker"}, []string{"sw-harness"}},
	{"sw-harness", "testing/harness", []string{"sw-kernel"}, nil},
	{"sw-broker", "daemon/broker", nil, nil},
	{"sw-provider-docker", "providers/docker", []string{"sw-kernel"}, nil},
	{"sw-kernel", "core/kernel", nil, []string{"sw-power-loss"}},
	{"sw-power-loss", "testing/power-loss", nil, nil},
	{"forge-other", "other", nil, nil},
	{"sw-conform", "providers/conform", []string{"sw-kernel"}, nil},
}

// fakeToolchain answers cargo, rustc, cc and mold, which runs only when mold is set: cargo metadata describes harnessCrates under the
// command's directory, and builds and tests succeed. A built forged's --version reports the
// stamp its build was given, or wrongStamp when set.
type fakeToolchain struct {
	mu         sync.Mutex
	rustc      string
	cc         string
	mold       string
	wrongStamp string
	stamp      string
	builds     []runner.Command
	// crates is the workspace cargo metadata describes: harnessCrates when nil.
	crates []fixtureCrate
	// failTests fails every cargo test.
	failTests bool
}

func (f *fakeToolchain) Run(_ context.Context, c runner.Command) (runner.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	switch {
	case strings.HasPrefix(line, "cargo metadata"):
		crates := f.crates
		if crates == nil {
			crates = harnessCrates
		}
		return runner.Result{Stdout: harnessMetadata(c.Dir, crates)}, nil
	case line == "rustc -vV":
		return runner.Result{Stdout: []byte(f.rustc)}, nil
	case line == "cargo -V":
		return runner.Result{Stdout: []byte("cargo 1.89.0\n")}, nil
	case line == "mold --version" && f.mold != "":
		return runner.Result{Stdout: []byte(f.mold + "\n")}, nil
	case line == c.Name+" --print sysroot":
		return runner.Result{Stdout: []byte(fakeSysroot + "\n")}, nil
	case strings.HasSuffix(c.Name, "cc") && line == c.Name+" --version":
		return runner.Result{Stdout: []byte(f.cc + "\n")}, nil
	case line == "sccache --version":
		// The user's Cargo configuration may name it; the wrapper preflight asks.
		return runner.Result{Stdout: []byte("sccache 0.19.0\n")}, nil
	case line == "kache --version":
		// The user's Cargo configuration may name it; the wrapper preflight asks.
		return runner.Result{Stdout: []byte("kache 2.5.0\n")}, nil
	case strings.HasPrefix(line, "cargo build"), strings.HasPrefix(line, "cargo test"):
		f.builds = append(f.builds, c)
		if v, ok := c.Env["SOMEWHERE_VERSION"]; ok {
			f.stamp = v
		} else if v, ok := c.Env["SOMEWHERE_VERSION"]; ok {
			f.stamp = v
		}
		if f.failTests && strings.HasPrefix(line, "cargo test") {
			return runner.Result{}, errors.New("a harness row failed")
		}
		return runner.Result{}, nil
	case (strings.HasSuffix(c.Name, "/forged") || strings.HasSuffix(c.Name, "/swd")) && line == c.Name+" --version":
		stamp := f.stamp
		if f.wrongStamp != "" {
			stamp = f.wrongStamp
		}
		return runner.Result{Stdout: fmt.Appendf(nil, `{"command":%q,"version":%q,"commit":%q}`, filepath.Base(c.Name), stamp, stamp)}, nil
	}
	return runner.Result{}, fmt.Errorf("fakeToolchain: no answer for %q", line)
}

// fakeSysroot is the sysroot the fake rustc prints.
const fakeSysroot = "/opt/forge-test-sysroot"

func (f *fakeToolchain) Replace(runner.Command) error { return errors.New("not used") }

func (f *fakeToolchain) buildCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.builds)
}

func harnessMetadata(root string, crates []fixtureCrate) []byte {
	type dep struct {
		Name string  `json:"name"`
		Kind *string `json:"kind"`
		Path string  `json:"path"`
	}
	type pkg struct {
		Name         string           `json:"name"`
		ManifestPath string           `json:"manifest_path"`
		Dependencies []dep            `json:"dependencies"`
		Targets      []map[string]any `json:"targets"`
		Features     map[string]any   `json:"features"`
	}
	dev := "dev"
	var pkgs []pkg
	dirOf := map[string]string{}
	for _, c := range crates {
		dirOf[c.name] = filepath.Join(root, c.dir)
	}
	for _, c := range crates {
		p := pkg{Name: c.name, ManifestPath: filepath.Join(root, c.dir, "Cargo.toml"), Dependencies: []dep{}, Targets: []map[string]any{}, Features: map[string]any{}}
		for _, d := range c.deps {
			p.Dependencies = append(p.Dependencies, dep{Name: d, Path: dirOf[d]})
		}
		for _, d := range c.dev {
			p.Dependencies = append(p.Dependencies, dep{Name: d, Kind: &dev, Path: dirOf[d]})
		}
		pkgs = append(pkgs, p)
	}
	data, _ := json.Marshal(map[string]any{"packages": pkgs, "target_directory": filepath.Join(root, "target")})
	return data
}

// harnessRepo is a repository holding harnessCrates, committed on main.
func harnessRepo(t *testing.T) (*fixture, string) {
	t.Helper()
	f := newFixture(t)
	files := map[string]string{"Cargo.toml": "[workspace]\n", "Cargo.lock": "# lock\n", ".gitignore": "target/\n"}
	for _, c := range harnessCrates {
		files[filepath.Join(c.dir, "Cargo.toml")] = "[package]\nname = \"" + c.name + "\"\n"
		files[filepath.Join(c.dir, "src", "lib.rs")] = "// " + c.name + "\n"
	}
	files["cli/main.go"] = "package main\n"
	files["daemon/swd/tests/harness/wiring.rs"] = "// the rows\n"
	for name := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(f.primary, name)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	f.commit(f.primary, "the workspace", files)
	return f, f.primary
}

// edits writes path in the checkout and answers how to put it back.
func edits(t *testing.T, f *fixture, root string) func(path, text string) func() {
	t.Helper()
	return func(path, text string) func() {
		t.Helper()
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		old, readErr := os.ReadFile(full)
		f.write(root, map[string]string{path: text})
		return func() {
			if readErr != nil {
				_ = os.Remove(full)
				return
			}
			f.write(root, map[string]string{path: string(old)})
		}
	}
}

// The binary key moves with what the binaries build from and nothing else; the tests key moves
// with that and with every test, and the harness crate forged's tests use through a
// development dependency reaches only the tests key.
func TestTheHarnessKeyChangesOnlyWithTheDaemonsInputs(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\nhost: x86_64-unknown-linux-gnu\n"}
	base := keysOf(t, tc, root, "")
	committed, closure, err := harnessKey(t.Context(), toolchain{run: tc}, root, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	if committed.Binary != base.Binary || committed.Tests != base.Tests {
		t.Fatal("a clean working tree's keys differ from its commit's")
	}
	var names []string
	for _, c := range closure {
		names = append(names, c.Name)
	}
	if want := []string{"sw-broker", "sw-kernel", "sw-provider-docker", "swd"}; !slices.Equal(names, want) {
		t.Fatalf("binary closure %v, want %v", names, want)
	}
	edit := edits(t, f, root)
	index := f.git(root, "status", "--porcelain")
	for _, c := range []struct {
		why, path     string
		binary, tests bool // whether each key moves
	}{
		{"an interface file", "cli/main.go", false, false},
		{"a crate outside the closure", "other/src/lib.rs", false, false},
		// The harness's tests read every crate's sources in a folder that holds a closure crate.
		{"a crate outside the closure beside one inside it", "providers/conform/src/lib.rs", false, true},
		{"a new crate folder beside the closure", "providers/new/src/lib.rs", false, true},
		{"a crate the daemon builds from", "core/kernel/src/lib.rs", true, true},
		{"a crate only the kernel's tests use", "testing/power-loss/src/lib.rs", false, true},
		{"the harness crate, a development dependency of forged", "testing/harness/src/lib.rs", false, true},
		{"a harness row", "daemon/swd/tests/harness/wiring.rs", false, true},
		{"a new test of a crate the daemon builds from", "core/kernel/tests/new.rs", false, true},
		{"a crate's test data", "daemon/swd/testdata/row.json", true, true},
		{"a new file in a root's crate", "daemon/swd/src/new.rs", true, true},
		{"a root's manifest", "daemon/swd/Cargo.toml", true, true},
		{"Cargo.lock", "Cargo.lock", true, true},
		{"the root manifest", "Cargo.toml", true, true},
	} {
		undo := edit(c.path, "// changed\n")
		got := keysOf(t, tc, root, "")
		undo()
		if (got.Binary.Hex != base.Binary.Hex) != c.binary || (got.Tests.Hex != base.Tests.Hex) != c.tests {
			t.Errorf("%s: binary key moved %t, tests key moved %t; want %t and %t", c.why,
				got.Binary.Hex != base.Binary.Hex, got.Tests.Hex != base.Tests.Hex, c.binary, c.tests)
		}
	}
	if after := f.git(root, "status", "--porcelain"); after != index {
		t.Fatalf("computing the key changed the checkout's status:\n%s\nwant:\n%s", after, index)
	}
	tc.rustc = "rustc 1.90.0\nhost: x86_64-unknown-linux-gnu\n"
	if got := keysOf(t, tc, root, ""); got.Binary.Hex == base.Binary.Hex || got.Tests.Hex == base.Tests.Hex {
		t.Error("a new toolchain kept a key")
	}
}

// The same harness crate as a normal dependency of forged is in the binary key: an edge's kind,
// not the crate, decides.
func TestANormalDependencyIsInTheBinaryKey(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	crates := slices.Clone(harnessCrates)
	crates[0] = fixtureCrate{"swd", "daemon/swd", []string{"sw-kernel", "sw-broker", "sw-harness"}, nil}
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", crates: crates}
	base := keysOf(t, tc, root, "")
	undo := edits(t, f, root)("testing/harness/src/lib.rs", "// changed\n")
	defer undo()
	if got := keysOf(t, tc, root, ""); got.Binary.Hex == base.Binary.Hex || got.Tests.Hex == base.Tests.Hex {
		t.Fatalf("a normal dependency's edit: binary key moved %t, tests key moved %t", got.Binary.Hex != base.Binary.Hex, got.Tests.Hex != base.Tests.Hex)
	}
}

func TestTheHarnessKeyReadsTheVariablesThatChangeTheBuild(t *testing.T) {
	t.Parallel()
	got := keyEnv([]string{"PATH=/bin", "RUSTFLAGS=-Ctarget-cpu=native", "CARGO_PROFILE_DEV_DEBUG=0", "CARGO_TARGET_DIR=/t", "CARGO_ENCODED_RUSTFLAGS=x"})
	want := []string{"CARGO_ENCODED_RUSTFLAGS=x", "CARGO_PROFILE_DEV_DEBUG=0", "RUSTFLAGS=-Ctarget-cpu=native"}
	if !slices.Equal(got, want) {
		t.Fatalf("keyEnv %v, want %v", got, want)
	}
}

// testCache is a cache in a temporary folder on a clock that moves one second a read.
func testCache(t *testing.T, out io.Writer) *HarnessCache {
	t.Helper()
	var tick atomic.Int64
	start := time.Date(2026, 11, 17, 9, 0, 0, 0, time.UTC)
	return &HarnessCache{Root: t.TempDir(), Keep: HarnessKeep, Out: out, now: func() time.Time {
		return start.Add(time.Duration(tick.Add(1)) * time.Second)
	}}
}

func testKey(n int) HarnessKey {
	return keyInputs{Toolchain: fmt.Sprintf("rustc %d", n)}.key()
}

func TestTheHarnessCacheKeepsTheFiveKeysUsedLast(t *testing.T) {
	t.Parallel()
	c := testCache(t, io.Discard)
	for n := range 7 {
		if _, built, err := c.Ensure(t.Context(), testKey(n), writingAll, func() {}); err != nil || !built {
			t.Fatalf("key %d: built %t, %v", n, built, err)
		}
		if n == 4 {
			// Using key 0 again keeps it.
			if _, ok := c.lookup(testKey(0).Hex); !ok {
				t.Fatal("key 0 is gone before the cache was full")
			}
		}
	}
	var kept []int
	for n := range 7 {
		if c.complete(testKey(n).Hex) {
			kept = append(kept, n)
		}
	}
	if want := []int{0, 3, 4, 5, 6}; !slices.Equal(kept, want) {
		t.Fatalf("kept keys %v, want %v", kept, want)
	}
	if _, err := os.Stat(c.Dir(testKey(1).Hex)); !os.IsNotExist(err) {
		t.Fatalf("a pruned key's folder is still there: %v", err)
	}
}

func TestASecondBuildOfAKeyWaitsAndReusesTheFirst(t *testing.T) {
	t.Parallel()
	c := testCache(t, io.Discard)
	key := testKey(1)
	started, release := make(chan struct{}), make(chan struct{})
	first := func(ctx context.Context, dir string) (string, map[string]string, error) {
		close(started)
		<-release
		return writingAll(ctx, dir)
	}
	type result struct {
		dir   string
		built bool
		err   error
	}
	firstDone := make(chan result, 1)
	go func() {
		dir, built, err := c.Ensure(t.Context(), key, first, func() {})
		firstDone <- result{dir, built, err}
	}()
	<-started
	waiting := make(chan struct{})
	var secondBuilt atomic.Bool
	second := func(context.Context, string) (string, map[string]string, error) {
		secondBuilt.Store(true)
		return "", nil, errors.New("the second build ran")
	}
	secondDone := make(chan result, 1)
	go func() {
		dir, built, err := c.Ensure(t.Context(), key, second, func() { close(waiting) })
		secondDone <- result{dir, built, err}
	}()
	<-waiting
	close(release)
	a, b := <-firstDone, <-secondDone
	if a.err != nil || !a.built || b.err != nil || b.built || b.dir != a.dir || secondBuilt.Load() {
		t.Fatalf("first %+v, second %+v, second built %t", a, b, secondBuilt.Load())
	}
}

func TestAFailedBuildLeavesNoFolderForItsKey(t *testing.T) {
	t.Parallel()
	c := testCache(t, io.Discard)
	key := testKey(1)
	failing := func(_ context.Context, dir string) (string, map[string]string, error) {
		if err := os.WriteFile(filepath.Join(dir, "swd"), []byte("half"), 0o600); err != nil {
			return "", nil, err
		}
		return "", nil, errors.New("cargo build failed")
	}
	if _, _, err := c.Ensure(t.Context(), key, failing, func() {}); err == nil || !strings.Contains(err.Error(), "cargo build failed") {
		t.Fatalf("Ensure: %v", err)
	}
	if _, err := os.Stat(c.Dir(key.Hex)); !os.IsNotExist(err) {
		t.Fatalf("the failed build left %s: %v", c.Dir(key.Hex), err)
	}
	// A folder a killed build left, without key.json, is built again and not used.
	if err := os.MkdirAll(c.Dir(key.Hex), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.lookup(key.Hex); ok {
		t.Fatal("a folder without key.json was used")
	}
	if _, built, err := c.Ensure(t.Context(), key, writingAll, func() {}); err != nil || !built {
		t.Fatalf("rebuild: built %t, %v", built, err)
	}
}

// A second repository's cache worktree is its own: two clones never share src.
func TestEachRepositoryHasItsOwnCacheWorktree(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	g, other := harnessRepo(t)
	c := testCache(t, f.out)
	mine, err := c.srcDir(root)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := c.srcDir(other)
	if err != nil || mine == theirs || filepath.Dir(mine) != c.Root {
		t.Fatalf("%s and %s, %v", mine, theirs, err)
	}
	_ = g
}

// The land's build after a land, through the cache's own worktree: it builds the first key,
// finds the same key after a commit that touches nothing the daemon builds from, and builds
// again after one that does.
func TestPopulateBuildsOnlyWhenTheKeyChanges(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	c := testCache(t, f.out)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n"}
	plant := func() {
		t.Helper()
		src, err := c.srcDir(root)
		if err != nil {
			t.Fatal(err)
		}
		for _, bin := range harnessBinaries(GatesProfile) {
			built := filepath.Join(c.Root, "target", profileDir(bin.Profile), bin.Bin)
			if err := os.MkdirAll(filepath.Dir(built), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(built, []byte(bin.Bin), 0o700); err != nil { // #nosec G306 -- a planted binary.
				t.Fatal(err)
			}
			d := built + ": " + filepath.Join(src, "core/kernel/src/lib.rs") + "\n"
			if err := os.WriteFile(built+".d", []byte(d), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	plant()
	first, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || first.Result != HarnessBuilt {
		t.Fatalf("first: %+v, %v\n%s", first, err, f.out)
	}
	// The four builds, the tests built ahead, and their run.
	builds := tc.buildCount()
	if builds != len(harnessBinaries(GatesProfile))+2 || tc.aheadRuns() != 1 {
		t.Fatalf("%d cargo runs, %d of them the tests built ahead, want %d and 1", builds, tc.aheadRuns(), len(harnessBinaries(GatesProfile))+2)
	}
	for _, b := range tc.builds {
		// --target-dir, not CARGO_TARGET_DIR, which sccache would key every compilation by.
		if _, set := b.Env["CARGO_TARGET_DIR"]; set || len(b.Args) < 3 || b.Args[1] != "--target-dir" || b.Args[2] != filepath.Join(c.Root, "target") {
			t.Fatalf("cargo ran without the cache's target folder: %+v", b)
		}
	}
	dir := c.Dir(first.Key)
	for _, bin := range harnessBinaries(GatesProfile) {
		if _, err := os.Stat(filepath.Join(dir, bin.Dest)); err != nil {
			t.Fatalf("the key's folder lacks %s: %v", bin.Dest, err)
		}
	}
	f.commit(root, "an interface change", map[string]string{"cli/main.go": "package main // changed\n"})
	again, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || again.Result != HarnessCached || again.Key != first.Key || tc.buildCount() != builds {
		t.Fatalf("after an interface change: %+v, %v, %d cargo runs", again, err, tc.buildCount())
	}
	f.commit(root, "a kernel change", map[string]string{"core/kernel/src/lib.rs": "// changed\n"})
	plant()
	third, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || third.Result != HarnessBuilt || third.Key == first.Key {
		t.Fatalf("after a kernel change: %+v, %v", third, err)
	}
	stamped := tc.cargoSince(t, builds, "--bin swd --profile gates")
	if stamped.Env["SOMEWHERE_VERSION"] != "harness-"+third.Key[:12] || !slices.Contains(stamped.UnsetEnv, "SOMEWHERE_BUILD_DATE") {
		t.Fatalf("the dist forged's stamp: %+v", stamped)
	}
}

func TestALandBuildsTheHarnessOffTheLockAndAFailureLeavesItLanded(t *testing.T) {
	t.Parallel()
	for _, fail := range []bool{false, true} {
		f := newFixture(t)
		f.branch("k", map[string]string{"k.txt": "k\n"})
		q := f.queue(passing)
		var lockFree, recordedFirst bool
		q.Harness = func(_ context.Context, _, commit string, _ io.Writer) (HarnessOutcome, error) {
			l, ok, err := tryLock(filepath.Join(f.state(), lockFile))
			if err == nil && ok {
				lockFree = true
				_ = l.release()
			}
			// A kill during the build must not lose the land: its line is already written.
			recs := f.records()
			recordedFirst = len(recs) == 1 && recs[0].Result == Landed && recs[0].Head == commit
			if fail {
				return HarnessOutcome{Key: "k", Result: HarnessFailed}, errors.New("cargo build failed")
			}
			return HarnessOutcome{Key: commit, Result: HarnessBuilt}, nil
		}
		rec, err := q.Land(t.Context(), "k", Smoke)
		if err != nil || rec.Result != Landed {
			t.Fatalf("fail %t: land %+v, %v", fail, rec, err)
		}
		if !lockFree || !recordedFirst {
			t.Fatalf("fail %t: lock free %t, land recorded before the build %t", fail, lockFree, recordedFirst)
		}
		recs := f.records()
		r := recs[len(recs)-1]
		switch {
		case len(recs) != 2 || recs[0].Result != Landed || r.Result != HarnessRecord || r.Harness == nil:
			t.Fatalf("fail %t: records %+v", fail, recs)
		case r.Harness == nil:
			t.Fatalf("fail %t: no harness in the record %+v", fail, r)
		case fail && (r.Harness.Result != HarnessFailed || !strings.Contains(r.Detail, "cargo build failed") || !strings.Contains(f.out.String(), "cargo build failed")):
			t.Fatalf("a failed build: record %+v, output %s", r, f.out)
		case !fail && (r.Harness.Result != HarnessBuilt || r.Harness.Key != r.Head || r.Detail != ""):
			t.Fatalf("a build: record %+v", r)
		}
	}
}
