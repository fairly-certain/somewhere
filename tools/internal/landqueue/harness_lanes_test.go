package landqueue

import (
	"context"
	"errors"
	"fmt"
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

// laneNames are a lane list as text: "gates[swd] debug[swd-harness sw-kind-docker sw-broker]".
func laneNames(lanes []buildLane) string {
	var parts []string
	for _, l := range lanes {
		var bins []string
		for _, b := range l.bins {
			bins = append(bins, b.Bin)
		}
		parts = append(parts, l.dir+"["+strings.Join(bins, " ")+"]")
	}
	return strings.Join(parts, " ")
}

// The optimised swd is a lane of its own beside the three debug binaries, whose order is
// kept; a harness whose swd is the debug one has one lane, so nothing runs at once.
func TestLanesGroupTheBinariesByProfileFolder(t *testing.T) {
	t.Parallel()
	for profile, want := range map[string]string{
		GatesProfile: "gates[swd] debug[swd-harness sw-kind-docker sw-broker]",
		DistProfile:  "dist[swd] debug[swd-harness sw-kind-docker sw-broker]",
		DevProfile:   "debug[swd swd-harness sw-kind-docker sw-broker]",
	} {
		if got := laneNames(lanesOf(harnessBinaries(profile))); got != want {
			t.Errorf("%s: lanes %s, want %s", profile, got, want)
		}
	}
}

// meetingToolchain is a fake toolchain whose optimised build and the debug lane's first cargo
// command each wait for the other to have started: lanes that ran one after the other would
// never meet.
type meetingToolchain struct {
	*fakeToolchain
	optimised, debug chan struct{}
	once             [2]sync.Once
	missed           chan string
	// alone turns the meeting off, for a build whose lanes run one after the other.
	alone bool
	// fail fails the cargo commands whose arguments, joined, contain it, after failing has
	// run, when set.
	fail    string
	failing func()
	// stopped counts the cargo commands that started with their context already done: a
	// build that stopped the other lane when one failed would start one so.
	stopped atomic.Int32
	// target, when set, is the target folder cargo writes to: a cargo build leaves its binary
	// there, and a cargo test leaves swd's own binaries in target/debug, as cargo does. src is
	// the checkout a build's dependency file names its source in.
	target, src string
}

// builtBy is what the fake's cargo writes as a binary: the command that built it.
func builtBy(args []string) string { return "built by cargo " + strings.Join(args, " ") }

func newMeetingToolchain() *meetingToolchain {
	return &meetingToolchain{
		fakeToolchain: &fakeToolchain{rustc: "rustc 1.89.0\n", cc: "cc 14"},
		optimised:     make(chan struct{}), debug: make(chan struct{}), missed: make(chan string, 2),
	}
}

func (m *meetingToolchain) Run(ctx context.Context, c runner.Command) (runner.Result, error) {
	line := strings.Join(c.Args, " ")
	if c.Name == "cargo" && ctx.Err() != nil {
		m.stopped.Add(1)
	}
	if !m.alone && c.Name == "cargo" && len(c.Args) > 0 && (c.Args[0] == "build" || c.Args[0] == "test") {
		mine, theirs, at := m.debug, m.optimised, 1
		if strings.Contains(line, "--profile") {
			mine, theirs, at = m.optimised, m.debug, 0
		}
		m.once[at].Do(func() {
			close(mine)
			select {
			case <-theirs:
			case <-time.After(10 * time.Second):
				m.missed <- line
			}
		})
	}
	res, err := m.fakeToolchain.Run(ctx, c)
	if err == nil && m.fail != "" && c.Name == "cargo" && strings.Contains(line, m.fail) {
		if m.failing != nil {
			m.failing()
		}
		return res, fmt.Errorf("the fake fails cargo %s", line)
	}
	if err == nil && m.target != "" && c.Name == "cargo" {
		err = m.leave(c.Args)
	}
	return res, err
}

// leave writes what a cargo command leaves in the target folder.
func (m *meetingToolchain) leave(args []string) error {
	var paths []string
	switch args[0] {
	case "build":
		dir := "debug"
		if at := slices.Index(args, "--profile"); at >= 0 {
			dir = args[at+1]
		}
		paths = []string{filepath.Join(m.target, dir, args[slices.Index(args, "--bin")+1])}
	case "test":
		spec := defaultHarnessSpec()
		paths = []string{filepath.Join(m.target, "debug", spec.DaemonBin), filepath.Join(m.target, "debug", spec.HarnessBin)}
	}
	for _, path := range paths {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(builtBy(args)), 0o700); err != nil { // #nosec G306 -- a planted binary.
			return err
		}
		d := path + ": " + filepath.Join(m.src, "core/kernel/src/lib.rs") + "\n"
		if err := os.WriteFile(path+".d", []byte(d), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// laneBuilder is a builder over a harness repository with the binaries planted.
func laneBuilder(t *testing.T, tc *meetingToolchain) (harnessBuilder, *syncBuffer) {
	t.Helper()
	_, root := harnessRepo(t)
	key, closure, tree, err := binaryKeyOf(t.Context(), tc.fakeToolchain, root)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	plantBinaries(t, target, root)
	out := &syncBuffer{}
	return harnessBuilder{run: tc, root: root, target: target, key: key, tree: tree, closure: closure, out: out}, out
}

// cargoLines are the fake toolchain's cargo commands whose arguments contain want, in order.
func cargoLines(tc *fakeToolchain, want string) []string {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	var out []string
	for _, c := range tc.builds {
		if line := strings.Join(c.Args, " "); strings.Contains(line, want) {
			out = append(out, line)
		}
	}
	return out
}

// The optimised swd builds while the debug binaries do; the debug lane builds the tests
// ahead first, with the arguments and the environment of their run, and then its binaries in
// their order, so that each binary's own build is the last to leave it in target/debug; and
// the stamp reaches the optimised build alone.
func TestTheProfilesBuildAtOnceAndTheTestsBuildAhead(t *testing.T) {
	t.Parallel()
	tc := newMeetingToolchain()
	b, out := laneBuilder(t, tc)
	if err := b.compile(t.Context()); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	select {
	case line := <-tc.missed:
		t.Fatalf("cargo %s ran alone: the profiles did not build at once\n%s", line, out)
	default:
	}
	var debug []string
	for _, c := range tc.builds {
		line := strings.Join(c.Args, " ")
		_, stamped := c.Env["SOMEWHERE_VERSION"]
		optimised := strings.Contains(line, "--profile gates")
		if stamped != optimised {
			t.Errorf("cargo %s: stamped %t", line, stamped)
		}
		if !optimised {
			debug = append(debug, line)
			for _, v := range stampVars {
				if !slices.Contains(c.UnsetEnv, v) {
					t.Errorf("cargo %s leaves %s set", line, v)
				}
			}
		}
	}
	want := []string{
		strings.Join(harnessTest, " ") + " --no-run",
		"build -p swd --locked --bin swd-harness --features harness",
		"build -p sw-provider-docker --locked --bin sw-kind-docker",
		"build -p sw-broker --locked --bin sw-broker",
	}
	if !slices.Equal(debug, want) {
		t.Fatalf("the debug lane ran %q, want %q", debug, want)
	}
	if len(tc.builds) != len(want)+1 {
		t.Fatalf("%d cargo commands, want %d: %v", len(tc.builds), len(want)+1, tc.builds)
	}
	// Each lane's lines carry its name, whole.
	for line := range strings.SplitSeq(strings.TrimSpace(out.String()), "\n") {
		if strings.Contains(line, "cargo ") && !strings.HasPrefix(line, "[gates] harness: cargo ") && !strings.HasPrefix(line, "[debug] harness: cargo ") {
			t.Errorf("a cargo line without its lane: %q", line)
		}
	}
	// The run that follows is the tests' own command, whole.
	if err := b.test(t.Context()); err != nil {
		t.Fatal(err)
	}
	if last := strings.Join(tc.builds[len(tc.builds)-1].Args, " "); last != strings.Join(harnessTest, " ") {
		t.Fatalf("the tests ran as cargo %s", last)
	}
}

// cargo test leaves swd's own binaries, built with the features the tests add, where the
// binaries' builds leave theirs. What is stored under the binary key is each binary's own
// build, the command the key names, whatever the tests built ahead left there: with the
// optimised swd, and with the debug one, whose stamp is checked on the stored file.
func TestTheStoredBinariesAreTheirOwnBuildsNotTheTests(t *testing.T) {
	for _, profile := range []string{GatesProfile, DevProfile} {
		t.Run(profile, func(t *testing.T) {
			t.Setenv(HarnessProfileEnv, profile)
			tc := newMeetingToolchain()
			// One lane has nothing to meet.
			tc.alone = profile == DevProfile
			b, out := laneBuilder(t, tc)
			tc.target, tc.src = b.target, b.root
			dir := t.TempDir()
			if _, _, err := b.build(t.Context(), dir); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			// Tests are built ahead only beside another lane: the debug swd has none.
			wantAhead := map[string]int{GatesProfile: 1, DevProfile: 0}[profile]
			if got := cargoLines(tc.fakeToolchain, "--no-run"); len(got) != wantAhead {
				t.Fatalf("the tests were built ahead %d times, want %d\n%s", len(got), wantAhead, out)
			}
			for _, bin := range b.key.binaries() {
				stored, err := os.ReadFile(filepath.Join(dir, bin.Dest))
				if err != nil {
					t.Fatal(err)
				}
				if want := builtBy(bin.cargoArgs()); string(stored) != want {
					t.Errorf("%s is stored as %q, want %q", bin.Dest, stored, want)
				}
			}
			// The run that follows leaves the tests' binaries there, after the store, as it did.
			if err := b.test(t.Context()); err != nil {
				t.Fatal(err)
			}
			left, err := os.ReadFile(b.built(b.key.binaries()[1]))
			if err != nil || string(left) != builtBy(harnessTest) {
				t.Fatalf("after the tests' run target/debug/swd-harness is %q, %v", left, err)
			}
		})
	}
}

// SOMEWHERE_HARNESS_SERIAL builds the binaries one after the other, in their order, with no
// test built ahead: the commands of a build before the lanes, storing the same binaries.
func TestTheSerialSwitchBuildsOneLaneAfterTheOther(t *testing.T) {
	t.Setenv(HarnessSerialEnv, "1")
	tc := newMeetingToolchain()
	tc.alone = true
	b, out := laneBuilder(t, tc)
	tc.target, tc.src = b.target, b.root
	dir := t.TempDir()
	if _, _, err := b.build(t.Context(), dir); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var want []string
	for _, bin := range b.key.binaries() {
		want = append(want, strings.Join(bin.cargoArgs(), " "))
	}
	if got := cargoLines(tc.fakeToolchain, ""); !slices.Equal(got, want) || len(want) != 4 {
		t.Fatalf("cargo ran %q, want %q", got, want)
	}
	if strings.Contains(out.String(), "[gates]") || strings.Contains(out.String(), "at once") {
		t.Fatalf("a serial build's output names lanes:\n%s", out)
	}
	for _, bin := range b.key.binaries() {
		stored, err := os.ReadFile(filepath.Join(dir, bin.Dest))
		if err != nil || string(stored) != builtBy(bin.cargoArgs()) {
			t.Errorf("%s is stored as %q, %v", bin.Dest, stored, err)
		}
	}
	for value, want := range map[string]bool{"": false, "0": false, "1": true, "yes": true} {
		t.Setenv(HarnessSerialEnv, value)
		if harnessSerial() != want {
			t.Errorf("%s=%q: serial %t", HarnessSerialEnv, value, !want)
		}
	}
}

// A lane that fails does not stop the other, whose cargo would leave rustc processes writing
// to the target folder: the debug lane ends, and the build fails with the optimised one's
// failure.
func TestALaneThatFailsLeavesTheOtherToEnd(t *testing.T) {
	t.Parallel()
	tc := newMeetingToolchain()
	tc.fail = "--profile gates"
	b, out := laneBuilder(t, tc)
	err := b.compile(t.Context())
	if err == nil || !strings.Contains(err.Error(), "cargo build -p swd --locked --bin swd --profile gates") {
		t.Fatalf("a failed optimised build: %v\n%s", err, out)
	}
	if got := cargoLines(tc.fakeToolchain, "--bin sw-broker"); len(got) != 1 {
		t.Fatalf("the debug lane did not end: %d builds of the broker\n%s", len(got), out)
	}
	if got := cargoLines(tc.fakeToolchain, "--no-run"); len(got) != 1 {
		t.Fatalf("the debug lane did not build the tests ahead: %d\n%s", len(got), out)
	}
	if n := tc.stopped.Load(); n != 0 {
		t.Fatalf("%d cargo commands of the debug lane started stopped: the failure stopped the other lane", n)
	}

	// And a debug build that fails ends its lane there: nothing builds after it.
	tc = newMeetingToolchain()
	tc.fail = "--bin sw-kind-docker"
	b, out = laneBuilder(t, tc)
	err = b.compile(t.Context())
	if err == nil || !strings.Contains(err.Error(), "--bin sw-kind-docker") {
		t.Fatalf("a failed debug build: %v\n%s", err, out)
	}
	if got := cargoLines(tc.fakeToolchain, "--bin sw-broker"); len(got) != 0 {
		t.Fatalf("the debug lane went on after its failure: %q", got)
	}
	if got := cargoLines(tc.fakeToolchain, "--profile gates"); len(got) != 1 || tc.stopped.Load() != 0 {
		t.Fatalf("the optimised lane did not run, or ran stopped (%d): %q", tc.stopped.Load(), got)
	}
}

// The tests built ahead decide nothing: when they do not build, the binaries are still built
// and stored, as they were when the tests' build was part of their run, and the run fails.
func TestTestsThatDoNotBuildAheadLeaveTheBuildAsItWas(t *testing.T) {
	t.Parallel()
	tc := newMeetingToolchain()
	tc.fail = "--no-run"
	b, out := laneBuilder(t, tc)
	if err := b.compile(t.Context()); err != nil {
		t.Fatalf("the tests' build ahead failed the binaries' build: %v\n%s", err, out)
	}
	if !strings.Contains(out.String(), "did not build ahead of their run") {
		t.Fatalf("the failure is not said:\n%s", out)
	}

	// Through a land's build: every cargo test fails, the build ahead and the run.
	f, root := harnessRepo(t)
	c := testCache(t, f.out)
	failing := &fakeToolchain{rustc: "rustc 1.89.0\n", failTests: true}
	src, err := c.srcDir(root)
	if err != nil {
		t.Fatal(err)
	}
	plantBinaries(t, c.Root+"/target", src)
	got, err := c.populate(t.Context(), toolchain{run: failing}, root, f.rev("HEAD"))
	if err == nil || got.Result != HarnessBuilt || got.TestsResult != HarnessFailed || !c.complete(got.Key) {
		t.Fatalf("a land whose tests fail: %+v, %v, stored %t\n%s", got, err, c.complete(got.Key), f.out)
	}
	if c.passed(HarnessKeys{Binary: HarnessKey{Hex: got.Key}, Tests: TestsKey{Hex: got.Tests}}) {
		t.Fatal("tests that failed are recorded as passed")
	}
}

// A build stopped while the tests build ahead ends its lane there, with the stop as its
// failure and without saying that the tests' run will explain it.
func TestAStoppedBuildAheadStopsItsLane(t *testing.T) {
	t.Parallel()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	tc := newMeetingToolchain()
	tc.fail, tc.failing = "--no-run", stop
	b, out := laneBuilder(t, tc)
	err := b.compile(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped build: %v\n%s", err, out)
	}
	if got := cargoLines(tc.fakeToolchain, "--bin swd-harness"); len(got) != 0 {
		t.Fatalf("the debug lane went on after the stop: %q", got)
	}
	if strings.Contains(out.String(), "did not build ahead") {
		t.Fatalf("a stop is said as a failure of the tests' build:\n%s", out)
	}
}

// A land's record says where its harness build's time went.
func TestPopulateRecordsItsParts(t *testing.T) {
	t.Parallel()
	f, root := harnessRepo(t)
	c := testCache(t, f.out)
	tc := &fakeToolchain{rustc: "rustc 1.89.0\n"}
	src, err := c.srcDir(root)
	if err != nil {
		t.Fatal(err)
	}
	plantBinaries(t, c.Root+"/target", src)
	built, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || built.Result != HarnessBuilt || built.TestsResult != HarnessTestsRan {
		t.Fatalf("%+v, %v\n%s", built, err, f.out)
	}
	if built.WaitMS <= 0 || built.BuildMS <= 0 || built.TestsMS <= 0 || built.WaitMS+built.BuildMS+built.TestsMS > built.MS {
		t.Fatalf("the parts of a build: %+v", built)
	}
	cached, err := c.populate(t.Context(), toolchain{run: tc}, root, f.rev("HEAD"))
	if err != nil || cached.Result != HarnessCached || cached.TestsResult != HarnessCached || cached.BuildMS != 0 || cached.TestsMS != 0 {
		t.Fatalf("a cached key has a build or a run: %+v, %v", cached, err)
	}
}

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

// Two lanes' writes reach the output a whole line at a time, each with its lane's name.
func TestLaneWritersKeepLinesWhole(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	out := &syncBuffer{}
	a := &laneWriter{mu: &mu, out: out, prefix: "[a] "}
	b := &laneWriter{mu: &mu, out: out, prefix: "[b] "}
	for _, w := range []struct {
		to   *laneWriter
		text string
	}{{a, "Compi"}, {b, "Finished\nRun"}, {a, "ling x\nCompiling y\npart"}, {b, "ning\n"}} {
		if n, err := w.to.Write([]byte(w.text)); err != nil || n != len(w.text) {
			t.Fatalf("write %q: %d, %v", w.text, n, err)
		}
	}
	a.flush()
	b.flush()
	a.flush()
	want := "[b] Finished\n[a] Compiling x\n[a] Compiling y\n[b] Running\n[a] part\n"
	if got := out.String(); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	// Many writers at once: every line arrives whole.
	out = &syncBuffer{}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			w := &laneWriter{mu: &mu, out: out, prefix: fmt.Sprintf("[%d] ", i)}
			for n := range 200 {
				_, _ = fmt.Fprintf(w, "line %d of ", n)
				_, _ = fmt.Fprintf(w, "lane %d\n", i)
			}
			w.flush()
		})
	}
	wg.Wait()
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 8*200 {
		t.Fatalf("%d lines, want %d", len(lines), 8*200)
	}
	for _, line := range lines {
		var lane, n, again int
		if _, err := fmt.Sscanf(line, "[%d] line %d of lane %d", &lane, &n, &again); err != nil || lane != again {
			t.Fatalf("a line that is not whole: %q", line)
		}
	}

	// One writer written from two goroutines, as a runner that copies a command's two streams
	// apart would: every line still arrives whole.
	out = &syncBuffer{}
	shared := &laneWriter{mu: &mu, out: out, prefix: "[s] "}
	for stream := range 2 {
		wg.Go(func() {
			for n := range 500 {
				_, _ = fmt.Fprintf(shared, "stream %d line %d\n", stream, n)
			}
		})
	}
	wg.Wait()
	shared.flush()
	lines = strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2*500 {
		t.Fatalf("%d lines from one writer, want %d", len(lines), 2*500)
	}
	for _, line := range lines {
		var stream, n int
		if _, err := fmt.Sscanf(line, "[s] stream %d line %d", &stream, &n); err != nil {
			t.Fatalf("a line that is not whole: %q", line)
		}
	}

	// A writer whose output fails says so to the command that writes.
	if _, err := (&laneWriter{mu: &mu, out: failingWriter{}, prefix: "[a] "}).Write([]byte("x\n")); err == nil {
		t.Fatal("a failed write is not reported")
	}
}
