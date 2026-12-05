package landqueue

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// cargoRuns counts the fake toolchain's cargo builds and the runs of cargo test. A cargo test
// --no-run, which builds the tests ahead of their run and runs none, is neither: aheadRuns
// counts those.
func (f *fakeToolchain) cargoRuns() (builds, tests int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.builds {
		switch {
		case len(c.Args) > 0 && c.Args[0] == "test" && slices.Contains(c.Args, "--no-run"):
		case len(c.Args) > 0 && c.Args[0] == "test":
			tests++
		default:
			builds++
		}
	}
	return builds, tests
}

// aheadRuns counts the fake toolchain's cargo test --no-run.
func (f *fakeToolchain) aheadRuns() (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.builds {
		if len(c.Args) > 0 && c.Args[0] == "test" && slices.Contains(c.Args, "--no-run") {
			n++
		}
	}
	return n
}

// cargoSince answers the first cargo command at or after index from whose arguments, joined,
// contain want: the lanes of a build run at once, so its commands are in no fixed order.
func (f *fakeToolchain) cargoSince(t *testing.T, from int, want string) runner.Command {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.builds[from:] {
		if strings.Contains(strings.Join(c.Args, " "), want) {
			return c
		}
	}
	t.Fatalf("no cargo command with %q among %d", want, len(f.builds)-from)
	return runner.Command{}
}

// gatesRun is a forged-rust whose gates record the binaries they were given.
func gatesRun(f *fixture, tc *fakeToolchain, c *HarnessCache) (harnessRun, *[]map[string]string) {
	var ran []map[string]string
	h := harnessRun{cache: c, t: toolchain{run: tc}, out: f.out, run: func(_ context.Context, env map[string]string) error {
		ran = append(ran, env)
		return nil
	}}
	return h, &ran
}

// forged-rust after a change to a harness row: the binaries come from the cache, no cargo
// build runs, forged's harness tests run once and their pass is recorded under the new tests
// key, and the gates run against the cached binaries every time. An uncommitted row change
// runs the tests and records nothing.
func TestATestOnlyChangeRunsTheTestsAgainstTheCachedBinaries(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"}
	c := testCache(t, f.out)
	h, ran := gatesRun(f, tc, c)
	plantBinaries(t, filepath.Join(root, "target"), root)
	step := func(why string, wantBuilds, wantTests int) HarnessKeys {
		t.Helper()
		b0, t0 := tc.cargoRuns()
		runs := len(*ran)
		if err := h.harness(t.Context(), root); err != nil {
			t.Fatalf("%s: %v\n%s", why, err, f.out)
		}
		b1, t1 := tc.cargoRuns()
		if b1-b0 != wantBuilds || t1-t0 != wantTests || len(*ran) != runs+1 {
			t.Fatalf("%s: %d cargo builds, %d cargo tests, %d gate runs; want %d, %d, 1\n%s", why, b1-b0, t1-t0, len(*ran)-runs, wantBuilds, wantTests, f.out)
		}
		return keysOf(t, tc, root, "")
	}
	first := step("the first run", len(harnessBinaries(GatesProfile)), 1)
	if !c.complete(first.Binary.Hex) || !c.passed(first) {
		t.Fatalf("the first run: stored %t, tests recorded %t", c.complete(first.Binary.Hex), c.passed(first))
	}
	step("the same checkout again", 0, 0)

	f.commit(root, "a harness row", map[string]string{"daemon/swd/tests/harness/wiring.rs": "// a row\n"})
	row := step("a committed row", 0, 1)
	if row.Binary != first.Binary || row.Tests == first.Tests || !c.passed(row) {
		t.Fatalf("a committed row: binary key kept %t, tests key moved %t, recorded %t", row.Binary == first.Binary, row.Tests != first.Tests, c.passed(row))
	}
	if got, want := (*ran)[len(*ran)-1]["SOMEWHERE_SWD_HARNESS"], filepath.Join(c.Dir(first.Binary.Hex), "swd-harness"); got != want {
		t.Fatalf("the gates ran against %s, not the cached %s", got, want)
	}
	step("the row again", 0, 0)

	f.write(root, map[string]string{"testing/harness/src/lib.rs": "// an uncommitted edit\n"})
	dirty := step("an uncommitted edit to the harness crate", 0, 1)
	if dirty.Binary != first.Binary || c.passed(dirty) {
		t.Fatalf("an uncommitted test edit: binary key kept %t, recorded %t", dirty.Binary == first.Binary, c.passed(dirty))
	}
	step("the uncommitted edit again", 0, 1)
}

// A failing harness test stops forged-rust before the gates and records no pass.
func TestAFailingHarnessTestRecordsNoPass(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14", failTests: true}
	c := testCache(t, f.out)
	h, ran := gatesRun(f, tc, c)
	plantBinaries(t, filepath.Join(root, "target"), root)
	if err := h.harness(t.Context(), root); err == nil || !strings.Contains(err.Error(), "a harness row failed") {
		t.Fatalf("harness: %v", err)
	}
	keys := keysOf(t, tc, root, "")
	if !c.complete(keys.Binary.Hex) || c.passed(keys) || len(*ran) != 0 {
		t.Fatalf("stored %t, recorded %t, gate runs %d", c.complete(keys.Binary.Hex), c.passed(keys), len(*ran))
	}
}

// A tests record vouches for its own binary key only: the same tests key's record under
// another binary key's folder, or a record naming another binary, is not a pass.
func TestATestsRecordNamesItsBinaries(t *testing.T) {
	t.Parallel()
	c := testCache(t, &syncBuffer{})
	a, b := testKey(1), testKey(2)
	for _, k := range []HarnessKey{a, b} {
		if _, _, err := c.Ensure(t.Context(), k, writingAll, func() {}); err != nil {
			t.Fatal(err)
		}
	}
	keys := HarnessKeys{Binary: a, Tests: testsInputs{Binary: a.Hex}.key()}
	if err := c.recordPass(keys, "a test"); err != nil {
		t.Fatal(err)
	}
	if !c.passed(keys) {
		t.Fatal("the record is not a pass")
	}
	if c.passed(HarnessKeys{Binary: b, Tests: keys.Tests}) {
		t.Fatal("a record under another binary key's folder is a pass")
	}
	// A record copied into another key's folder still names its own binaries.
	moved := HarnessKeys{Binary: b, Tests: keys.Tests}
	if err := os.MkdirAll(filepath.Dir(c.passPath(moved)), 0o750); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(c.passPath(keys))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.passPath(moved), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if c.passed(moved) {
		t.Fatal("a record naming another binary key is a pass")
	}
}

// The prune keeps the five binary keys used last, and a pruned key's tests records go with
// its folder.
func TestTheTestsRecordsGoWithTheirBinaryKey(t *testing.T) {
	t.Parallel()
	c := testCache(t, &syncBuffer{})
	var all []HarnessKeys
	for n := range HarnessKeep + 1 {
		k := testKey(n)
		if _, _, err := c.Ensure(t.Context(), k, writingAll, func() {}); err != nil {
			t.Fatal(err)
		}
		keys := HarnessKeys{Binary: k, Tests: testsInputs{Binary: k.Hex}.key()}
		if err := c.recordPass(keys, "a test"); err != nil {
			t.Fatal(err)
		}
		all = append(all, keys)
	}
	if c.complete(all[0].Binary.Hex) || c.passed(all[0]) {
		t.Fatal("the key used first kept its folder or its tests record")
	}
	if _, err := os.Stat(filepath.Dir(c.passPath(all[0]))); !os.IsNotExist(err) {
		t.Fatalf("the pruned key's tests records are still there: %v", err)
	}
	for _, keys := range all[1:] {
		if !c.complete(keys.Binary.Hex) || !c.passed(keys) {
			t.Fatalf("key %s: kept %t, recorded %t", keys.Binary.Short(), c.complete(keys.Binary.Hex), c.passed(keys))
		}
	}
}

// After a land that changes only a test, the queue's build finds the binary key, builds
// nothing and runs the tests the new tests key lacks; a land that changes neither runs nothing,
// and a failing test fails the build and records nothing.
func TestPopulateRunsTheTestsATestOnlyLandNeeds(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	c := testCache(t, f.out)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n"}
	src, err := c.srcDir(root)
	if err != nil {
		t.Fatal(err)
	}
	plantBinaries(t, filepath.Join(c.Root, "target"), src)
	first, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || first.Result != HarnessBuilt || first.TestsResult != HarnessTestsRan {
		t.Fatalf("first: %+v, %v\n%s", first, err, f.out)
	}
	land := func(why string, files map[string]string, result, tests string) HarnessOutcome {
		t.Helper()
		f.commit(root, why, files)
		b0, t0 := tc.cargoRuns()
		got, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
		b1, t1 := tc.cargoRuns()
		ranTests := 0
		if tests == HarnessTestsRan || tests == HarnessFailed {
			ranTests = 1
		}
		if got.Result != result || got.TestsResult != tests || b1 != b0 || t1-t0 != ranTests || (err != nil) != (tests == HarnessFailed) {
			t.Fatalf("%s: %+v, %v, %d builds, %d tests\n%s", why, got, err, b1-b0, t1-t0, f.out)
		}
		return got
	}
	row := land("a harness row", map[string]string{"daemon/swd/tests/harness/wiring.rs": "// a row\n"}, HarnessCached, HarnessTestsRan)
	if row.Key != first.Key || row.Tests == first.Tests {
		t.Fatalf("a row: %+v after %+v", row, first)
	}
	land("an interface change", map[string]string{"cli/main.go": "package main // changed\n"}, HarnessCached, HarnessCached)
	tc.mu.Lock()
	tc.failTests = true
	tc.mu.Unlock()
	failed := land("a failing row", map[string]string{"daemon/swd/tests/harness/wiring.rs": "// a failing row\n"}, HarnessCached, HarnessFailed)
	if c.passed(HarnessKeys{Binary: HarnessKey{Hex: failed.Key}, Tests: TestsKey{Hex: failed.Tests}}) {
		t.Fatal("a failing row's tests key is recorded")
	}
}
