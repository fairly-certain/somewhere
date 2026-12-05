package landqueue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/tools/internal/checktier"
)

// HarnessOutcome is what a land's harness build did, in its record: Key and Result are the
// binary key's and whether its binaries were built, Tests and TestsResult the tests key's and
// whether forged's harness tests ran. MS is the whole of it; WaitMS, BuildMS and TestsMS are
// its parts, so a slow one says where its time went: the wait for another land's build to
// give up the cache's checkout, the binaries' build with the tests built ahead beside it, and
// the tests' run.
type HarnessOutcome struct {
	Key         string `json:"key,omitempty"`
	Result      string `json:"result"`
	Tests       string `json:"tests,omitempty"`
	TestsResult string `json:"tests_result,omitempty"`
	MS          int64  `json:"ms"`
	WaitMS      int64  `json:"wait_ms,omitempty"`
	BuildMS     int64  `json:"build_ms,omitempty"`
	TestsMS     int64  `json:"tests_ms,omitempty"`
}

// The results of a harness build after a land.
const (
	HarnessBuilt  = "built"
	HarnessCached = "cached"
	HarnessFailed = "failed"
	// HarnessTestsRan is a tests key whose tests ran and passed and are now recorded.
	HarnessTestsRan = "ran"
)

// HarnessFunc builds the harness of commit, from the repository that holds dir, after a land.
type HarnessFunc func(ctx context.Context, dir, commit string, out io.Writer) (HarnessOutcome, error)

// harnessBuilder builds a key's binaries in a checkout and copies them into the key's folder.
type harnessBuilder struct {
	run     runner.Runner
	root    string // the checkout
	target  string // its cargo target folder
	key     HarnessKey
	tree    string // the git tree the key was computed from, which inside checks sources against
	closure []checktier.Crate
	out     io.Writer
	from    string
}

func profileDir(profile string) string {
	if profile == "dev" {
		return "debug"
	}
	return profile
}

// cargo runs cargo in the checkout with the stamp's variables unset, then set from env.
func (b harnessBuilder) cargo(ctx context.Context, env map[string]string, args ...string) error {
	return b.cargoTo(ctx, b.out, env, args...)
}

// cargoTo is cargo with its output written to out.
func (b harnessBuilder) cargoTo(ctx context.Context, out io.Writer, env map[string]string, args ...string) error {
	_, _ = fmt.Fprintf(out, "harness: cargo %s\n", strings.Join(args, " "))
	unset := slices.DeleteFunc(slices.Clone(cargoEnvUnset), func(v string) bool { _, set := env[v]; return set })
	_, err := b.run.Run(ctx, runner.Command{
		Name: "cargo", Args: args, Dir: b.root, Env: env, UnsetEnv: unset, Stdout: out, Stderr: out,
	})
	if err != nil {
		return fmt.Errorf("cargo %s: %w", strings.Join(args, " "), err)
	}
	return nil
}

// built is a binary's path in the target folder.
func (b harnessBuilder) built(bin harnessBinary) string {
	return filepath.Join(b.target, profileDir(bin.Profile), bin.Bin)
}

// build compiles the binaries and stores them into dir: a HarnessBuild. It runs no test: the
// tests' pass is recorded under the tests key apart. Beside the optimised swd it builds the
// tests ahead of their run (buildLanes).
func (b harnessBuilder) build(ctx context.Context, dir string) (string, map[string]string, error) {
	if err := b.compile(ctx); err != nil {
		return "", nil, err
	}
	files, err := b.store(dir)
	return b.from, files, err
}

// compile builds every binary in the checkout, the profiles at once (buildLanes), checks that
// each binary's sources lie inside the binary key's inputs, and checks the stamped forged's
// --version.
func (b harnessBuilder) compile(ctx context.Context) error {
	// A host without the linker the Cargo configuration names is told so before the first build.
	if err := checktier.LinkerPreflight(b.root, runtime.GOOS, runtime.GOARCH, exec.LookPath); err != nil {
		return err
	}
	// And a user-wide rustc wrapper that no longer runs would fail every build below.
	if err := checktier.WrapperPreflight(ctx, checktier.CargoHome(os.LookupEnv), os.LookupEnv, func(ctx context.Context, name string, args ...string) error {
		_, err := b.run.Run(ctx, runner.Command{Name: name, Args: args, Dir: b.root})
		return err
	}); err != nil {
		return err
	}
	if err := b.buildLanes(ctx); err != nil {
		return err
	}
	allowed, err := b.sourceRoots(ctx)
	if err != nil {
		return err
	}
	tracked, err := b.trackedFiles()
	if err != nil {
		return err
	}
	for _, bin := range b.key.binaries() {
		if err := b.inside(b.built(bin)+".d", allowed, tracked); err != nil {
			return err
		}
		if bin.Stamped {
			if err := b.checkStamp(ctx, b.built(bin)); err != nil {
				return err
			}
		}
	}
	return nil
}

// buildEnv is what a binary's cargo build adds to the environment.
func (b harnessBuilder) buildEnv(bin harnessBinary) map[string]string {
	env := map[string]string{}
	if bin.Stamped {
		env = harnessStamp(b.key)
	}
	// Every dist build compiles each crate itself, with no rustc wrapper: no cache can
	// serve a binary built with the shipped profile (docs/contributing/README.md,
	// "sccache for every build").
	if bin.Profile == DistProfile {
		env["RUSTC_WRAPPER"] = ""
	}
	return env
}

// buildLane is the binaries cargo builds into one profile's folder of the target folder, in
// the order it builds them.
type buildLane struct {
	dir  string
	bins []harnessBinary
}

// lanesOf groups the binaries by the folder their profile builds into, each lane and its
// binaries in the binaries' order. Cargo holds a lock on a profile's folder for the whole of
// a build, so two builds of one profile run one after the other whoever starts them, and
// builds of different profiles write nothing the other reads.
func lanesOf(bins []harnessBinary) []buildLane {
	var lanes []buildLane
	for _, bin := range bins {
		dir := profileDir(bin.Profile)
		at := slices.IndexFunc(lanes, func(l buildLane) bool { return l.dir == dir })
		if at < 0 {
			lanes = append(lanes, buildLane{dir: dir})
			at = len(lanes) - 1
		}
		lanes[at].bins = append(lanes[at].bins, bin)
	}
	return lanes
}

// testsDir is the folder of the target folder cargo test builds into: the test profile
// inherits dev.
var testsDir = profileDir(DevProfile)

// HarnessSerialEnv, set to anything but empty or 0, builds the lanes one after the other
// with no test built ahead, as every build did before 5 December 2026: for a host with too
// little memory or too few cores for two builds of swd at once. It changes the order of the
// builds, not what they make, so no key reads it.
const HarnessSerialEnv = "SOMEWHERE_HARNESS_SERIAL"

func harnessSerial() bool {
	v := os.Getenv(HarnessSerialEnv)
	return v != "" && v != "0"
}

// buildLanes runs every binary's cargo build, the same commands in the same order as one
// after the other, with the lanes of different profiles at once: the optimised swd beside the
// three debug binaries. The debug lane first builds forged's harness tests ahead of their run
// (testsAhead): every build here is followed by that run, which then finds them built.
//
// What it saves is wall time, not work, and only where cores stand idle. One after the
// other, a land's build spent 70 s on the optimised swd, 21 s on the debug binaries and 38 s
// building the tests (5 December 2026, CARGO_BUILD_JOBS=4), and for most of each a single
// rustc ran. At once, the 130 s end in about the longer lane's time on a quiet host, and in
// about the same 130 s on one whose cores other builds already fill. Each lane's cargo takes
// the whole job count, so for as long as both run this build may ask for twice the cores and
// the memory of one cargo: SOMEWHERE_HARNESS_SERIAL turns the lanes off.
//
// With one lane, a harness whose swd is the debug one, or with SOMEWHERE_HARNESS_SERIAL set,
// the lanes run one after the other, no test is built ahead, and the output goes to out as
// it comes: the build every build was before.
//
// The tests are built before the lane's binaries, never after. cargo test builds swd's own
// binaries beside the tests, with the features the tests' development dependencies add, and
// leaves them at target/debug/swd and target/debug/swd-harness, where the binaries' builds
// leave theirs. The last build to end is the one whose binary is there: it must be the
// binary's own cargo build, the one the binary key names, since that file is what is checked
// and stored. So the lane ends as a build with no tests ahead ends.
//
// A lane that fails does not stop the other: a killed cargo leaves its rustc processes
// writing to the target folder, which the next build there would race. Every lane ends
// before this answers, with every lane's failure.
func (b harnessBuilder) buildLanes(ctx context.Context) error {
	lanes := lanesOf(b.key.binaries())
	atOnce := len(lanes) > 1 && !harnessSerial()
	began := time.Now()
	took := make([]time.Duration, len(lanes))
	run := func(i int, out io.Writer) error {
		defer func() { took[i] = time.Since(began) }()
		if atOnce && lanes[i].dir == testsDir {
			if err := b.testsAhead(ctx, out); err != nil {
				return err
			}
		}
		for _, bin := range lanes[i].bins {
			if err := b.cargoTo(ctx, out, b.buildEnv(bin), bin.cargoArgs()...); err != nil {
				return err
			}
		}
		return nil
	}
	if !atOnce {
		for i := range lanes {
			if err := run(i, b.out); err != nil {
				return err
			}
		}
		return nil
	}
	var mu sync.Mutex
	errs := make([]error, len(lanes))
	var wg sync.WaitGroup
	for i, lane := range lanes {
		wg.Go(func() {
			out := &laneWriter{mu: &mu, out: b.out, prefix: "[" + lane.dir + "] "}
			errs[i] = run(i, out)
			out.flush()
		})
	}
	wg.Wait()
	parts := make([]string, len(lanes))
	for i, lane := range lanes {
		parts[i] = fmt.Sprintf("%s %s", lane.dir, took[i].Round(100*time.Millisecond))
	}
	_, _ = fmt.Fprintf(b.out, "harness: the builds ran at once, one lane for each profile, in %s: %s\n", time.Since(began).Round(100*time.Millisecond), strings.Join(parts, ", "))
	return errors.Join(errs...)
}

// testsAhead builds forged's harness tests without running them, with the environment and the
// arguments of their run (test) and --no-run, so the run that follows builds nothing. It
// decides nothing: a failure is said and left to the run, which fails the same way and is
// what the record and the tests key's pass go by. Only a build that was stopped is an error:
// its lane builds nothing more.
func (b harnessBuilder) testsAhead(ctx context.Context, out io.Writer) error {
	args := append(slices.Clone(b.key.spec.normalized().testArgs()), "--no-run")
	err := b.cargoTo(ctx, out, nil, args...)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "harness: the harness's tests did not build ahead of their run, which will say why: %v\n", err)
	}
	return nil
}

// laneWriter writes a lane's output to out a whole line at a time, each with the lane's
// prefix, under the mutex the lanes share: two cargo processes' lines never mix within a
// line, and a runner that copies a command's two streams from two goroutines may write to
// one laneWriter from both.
type laneWriter struct {
	mu     *sync.Mutex
	out    io.Writer
	prefix string
	rest   []byte
}

func (w *laneWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.rest = append(w.rest, p...)
	end := bytes.LastIndexByte(w.rest, '\n')
	if end < 0 {
		return len(p), nil
	}
	lines := w.rest[:end+1]
	var text bytes.Buffer
	for len(lines) > 0 {
		at := bytes.IndexByte(lines, '\n')
		text.WriteString(w.prefix)
		text.Write(lines[:at+1])
		lines = lines[at+1:]
	}
	w.rest = append(w.rest[:0], w.rest[end+1:]...)
	if _, err := w.out.Write(text.Bytes()); err != nil {
		return 0, err
	}
	return len(p), nil
}

// flush writes a last line that has no newline.
func (w *laneWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.rest) == 0 {
		return
	}
	_, _ = fmt.Fprintf(w.out, "%s%s\n", w.prefix, w.rest)
	w.rest = nil
}

// test runs forged's harness tests in the checkout. They start the forged and forged-harness
// that cargo builds beside the test, not the cached binaries. forged starts forge-broker from
// beside its own binary in target/debug, which cargo test -p forged does not build: no row
// uses the broker on 18 November 2026; a row that does must build it first.
func (b harnessBuilder) test(ctx context.Context) error {
	return b.cargo(ctx, nil, b.key.spec.normalized().testArgs()...)
}

// checkStamp runs the stamped forged's --version and checks that it reports the stamp the
// build passed: the path by which make passes a build stamp to stamp.rs, which the release
// build uses with the commit, still reaches the binary.
func (b harnessBuilder) checkStamp(ctx context.Context, binary string) error {
	res, err := b.run.Run(ctx, runner.Command{Name: binary, Args: []string{"--version"}, Dir: b.root})
	if err != nil {
		return fmt.Errorf("%s --version: %w", binary, err)
	}
	var v struct {
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(res.Stdout, &v); err != nil {
		return fmt.Errorf("%s --version printed %q: %w", binary, res.Stdout, err)
	}
	want := harnessStamp(b.key)
	if v.Version != want["SOMEWHERE_VERSION"] || v.Commit != want["SOMEWHERE_COMMIT"] {
		return fmt.Errorf("%s --version reports version %q and commit %q, not the stamp %q it was built with", binary, v.Version, v.Commit, want["SOMEWHERE_VERSION"])
	}
	return nil
}

// store copies the compiled binaries into dir and answers each one's SHA-256.
func (b harnessBuilder) store(dir string) (map[string]string, error) {
	files := map[string]string{}
	for _, bin := range b.key.binaries() {
		data, err := os.ReadFile(b.built(bin)) // #nosec G304 -- the build's own output.
		if err != nil {
			return nil, err
		}
		if err := atomicfile.Write(filepath.Join(dir, bin.Dest), data, 0o755, 0o755); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		files[bin.Dest] = hex.EncodeToString(sum[:])
	}
	return files, nil
}

// inside checks a binary's dependency file. Every path it names, with its symbolic links
// resolved, must be in the target folder, a file of the key's tree in a crate of the binary
// closure outside its tests folder, or under the toolchain's sysroot or Cargo's registry or
// git checkouts, whose sources Cargo.lock and the toolchain in the key name. Anything else
// would change the binary without changing the binary key, so the build is not stored: a
// file include_str! reads from outside its crate or from a crate's tests, a symbolic link
// that leads out of the key, an ignored file in a crate folder such as a .env, an absolute
// include, or a path dependency or [patch] outside the checkout. Every folder it compares
// against is resolved here, as each path is: on macOS a temporary or home folder may lie
// under a symbolic link, /var to /private/var.
func (b harnessBuilder) inside(depFile string, allowed []string, tracked map[string]bool) error {
	data, err := os.ReadFile(depFile) // #nosec G304 -- the build's own dependency file.
	if err != nil {
		return err
	}
	root, err := filepath.EvalSymlinks(b.root)
	if err != nil {
		return err
	}
	target := resolved(b.target)
	roots := make([]string, 0, len(allowed))
	for _, dir := range allowed {
		roots = append(roots, resolved(dir))
	}
	var outside []string
	for _, dep := range depPaths(string(data)) {
		dep = filepath.Clean(dep)
		actual, err := filepath.EvalSymlinks(dep)
		switch {
		case err != nil:
			outside = append(outside, dep+" (unreadable)")
		case under(actual, target):
		case under(actual, root):
			rel := filepath.ToSlash(strings.TrimPrefix(actual, root+string(filepath.Separator)))
			inClosure := slices.ContainsFunc(b.closure, func(c checktier.Crate) bool {
				return strings.HasPrefix(rel, c.Dir+"/") && !strings.HasPrefix(rel, c.Dir+"/"+testsFolder+"/")
			})
			inFolder := slices.ContainsFunc(harnessFolders, func(f string) bool {
				return strings.HasPrefix(rel, f+"/")
			})
			if !tracked[rel] || (!inClosure && !slices.Contains(harnessFiles, rel) && !inFolder) {
				outside = append(outside, rel)
			}
		case slices.ContainsFunc(roots, func(dir string) bool { return under(actual, dir) }):
		default:
			outside = append(outside, actual)
		}
	}
	if len(outside) > 0 {
		return fmt.Errorf("%s reads sources the binary key does not cover, so the build is not stored: %s", filepath.Base(strings.TrimSuffix(depFile, ".d")), strings.Join(outside, ", "))
	}
	return nil
}

// under says whether path is dir or inside it.
func under(path, dir string) bool {
	return dir != "" && (path == dir || strings.HasPrefix(path, dir+string(filepath.Separator)))
}

// resolved is path with its symbolic links resolved, or cleaned when it does not exist.
func resolved(path string) string {
	if actual, err := filepath.EvalSymlinks(path); err == nil {
		return actual
	}
	return filepath.Clean(path)
}

// sourceRoots are the folders outside the checkout a binary may read sources from: the
// toolchain's sysroot, which the key's rustc -vV names, and Cargo's registry and git
// checkouts, whose sources Cargo.lock names by version and checksum or commit.
func (b harnessBuilder) sourceRoots(ctx context.Context) ([]string, error) {
	res, err := b.run.Run(ctx, runner.Command{Name: rustcCommand(), Args: []string{"--print", "sysroot"}, Dir: b.root, UnsetEnv: cargoEnvUnset})
	if err != nil {
		return nil, fmt.Errorf("%s --print sysroot: %w", rustcCommand(), err)
	}
	roots := []string{strings.TrimSpace(string(res.Stdout))}
	if home := checktier.CargoHome(os.LookupEnv); home != "" {
		roots = append(roots, filepath.Join(home, "registry"), filepath.Join(home, "git"))
	}
	return roots, nil
}

// trackedFiles are the files of the key's tree in the binary closure's crate folders and
// the shared files listed in harnessFiles.
func (b harnessBuilder) trackedFiles() (map[string]bool, error) {
	if b.tree == "" {
		return nil, errors.New("the harness build has no tree to check its sources against")
	}
	args := []string{"ls-tree", "-r", "--name-only", "--full-tree", "-z", b.tree, "--"}
	for _, c := range b.closure {
		args = append(args, c.Dir+"/")
	}
	args = append(args, harnessFiles...)
	for _, f := range harnessFolders {
		args = append(args, f+"/")
	}
	out, err := git(b.root, args...)
	if err != nil {
		return nil, err
	}
	files := map[string]bool{}
	for f := range strings.SplitSeq(out, "\x00") {
		if f != "" {
			files[f] = true
		}
	}
	return files, nil
}

// depPaths reads the dependencies of a make-style dependency file's first rule, whose
// spaces in a path are escaped with a backslash.
func depPaths(text string) []string {
	first, _, _ := strings.Cut(text, "\n")
	_, deps, ok := strings.Cut(first, ": ")
	if !ok {
		return nil
	}
	var out []string
	var cur strings.Builder
	for i := 0; i < len(deps); i++ {
		switch {
		case deps[i] == '\\' && i+1 < len(deps) && deps[i+1] == ' ':
			cur.WriteByte(' ')
			i++
		case deps[i] == ' ':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(deps[i])
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// harnessRun is what HarnessRun reads from the host, apart so a test can stand in for it.
type harnessRun struct {
	cache *HarnessCache
	t     toolchain
	out   io.Writer
	// run runs the gates' command with the binaries' variables.
	run func(ctx context.Context, env map[string]string) error
}

// HarnessRun runs command with the harness binaries of the checkout that holds dir, as it is
// now, in FORGE_FORGED_BINARY, FORGE_FORGED_HARNESS and FORGE_DOCKER_BUNDLE, and the binary key
// in FORGE_HARNESS_KEY, after forged's harness tests. It is what make swd-rust runs
// the gates with.
//
// The binaries: a checkout whose binary key is its HEAD's uses the cache: a verified key runs
// under a shared lock the prune respects, and a missing or damaged one is built here, stored
// and then used. A checkout with an uncommitted change the binaries build from builds here and
// runs against target/ without storing: a key stored from uncommitted edits would be one no
// commit has, and a build that raced an edit could store binaries under the wrong key, which
// every later checkout with that key would trust.
//
// The tests: forged's harness tests run unless the binary key's folder records a pass of the
// checkout's tests key. A pass is recorded only when the binaries came from the cache and the
// tests key is HEAD's, before and after the run.
func HarnessRun(ctx context.Context, dir string, command []string, stdout, stderr io.Writer) error {
	cache, err := DefaultHarnessCache(stderr)
	if err != nil {
		return err
	}
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	h := harnessRun{cache: cache, t: toolchain{run: runner.ExecRunner{}}, out: stderr}
	h.run = func(ctx context.Context, env map[string]string) error {
		_, err := runner.ExecRunner{}.Run(ctx, runner.Command{
			Name: command[0], Args: command[1:], Dir: cwd, Env: env,
			UnsetEnv: []string{"MAKEFLAGS", "MFLAGS", "MAKELEVEL", "MAKEOVERRIDES"},
			Stdout:   stdout, Stderr: stderr, Interactive: true,
		})
		return err
	}
	return h.harness(ctx, dir)
}

func (h harnessRun) harness(ctx context.Context, dir string) error {
	root, err := git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	snap, err := loadHarnessHostSnapshot(ctx, h.t, root)
	if err != nil {
		return err
	}
	keys, closure, err := harnessKeyWithSnapshot(ctx, root, "", snap)
	if err != nil {
		return err
	}
	head, _, err := harnessKeyWithSnapshot(ctx, root, "HEAD", snap)
	if err != nil {
		return err
	}
	key := keys.Binary
	clean := head.Binary.Hex == key.Hex
	b := harnessBuilder{run: h.t.run, root: root, target: snap.target, key: key, tree: keys.tree, closure: closure, out: h.out, from: "the checkout " + root}
	for range 2 {
		found, release, ok, err := h.cache.use(ctx, key.Hex)
		if err != nil {
			return err
		}
		if ok {
			h.cache.say("key %s is in the cache: the gates run against %s, forged built with the %s profile, and no binary is built", key.Short(), found, key.Profile)
			err := h.tests(ctx, b, root, keys, head.Tests.Hex == keys.Tests.Hex)
			if err == nil {
				err = h.run(ctx, binaryEnv(key, func(bin harnessBinary) string { return filepath.Join(found, bin.Dest) }))
			}
			release()
			return err
		}
		if !clean {
			h.cache.say("key %s is not in the cache and the checkout has changes the binaries build from: building here, forged with the %s profile, not storing", key.Short(), key.Profile)
			if err := b.compile(ctx); err != nil {
				return err
			}
			if err := b.test(ctx); err != nil {
				return err
			}
			return h.run(ctx, binaryEnv(key, b.built))
		}
		h.cache.say("key %s is not in the cache: building the binaries in %s, forged with the %s profile, and storing them", key.Short(), root, key.Profile)
		build := func(ctx context.Context, into string) (string, map[string]string, error) {
			if err := b.compile(ctx); err != nil {
				return "", nil, err
			}
			// A checkout edited during the build may have built from the edit: store only
			// when it still has HEAD's key.
			again, _, err := harnessKey(ctx, h.t, root, "")
			if err != nil {
				return "", nil, err
			}
			if again.Binary.Hex != key.Hex {
				return "", nil, errors.New("the binaries' sources changed during the build; run it again")
			}
			files, err := b.store(into)
			return b.from, files, err
		}
		if _, _, err := h.cache.Ensure(ctx, key, build, func() {
			h.cache.say("waiting for another build of key %s", key.Short())
		}); err != nil {
			return err
		}
	}
	return fmt.Errorf("key %s was stored but fails its check", key.Short())
}

// tests runs forged's harness tests in the checkout unless the binary key's folder, which the
// caller holds, records a pass of the tests key, and records a pass when the tests key is
// HEAD's and the same after the run. A known limit: an edit made during the run and reverted before it
// ends reads the same before and after, so the pass is recorded although the tests may have
// built from the edit.
func (h harnessRun) tests(ctx context.Context, b harnessBuilder, root string, keys HarnessKeys, clean bool) error {
	if h.cache.passed(keys) {
		h.cache.say("tests key %s passed with these binaries: forged's harness tests do not run again", keys.Tests.Short())
		return nil
	}
	h.cache.say("tests key %s has no pass with these binaries: running forged's harness tests", keys.Tests.Short())
	if err := b.test(ctx); err != nil {
		return err
	}
	if !clean {
		h.cache.say("the checkout has changes the harness's tests read: their pass is not recorded")
		return nil
	}
	again, _, err := harnessKey(ctx, h.t, root, "")
	if err != nil {
		return err
	}
	if again.Tests.Hex != keys.Tests.Hex {
		h.cache.say("the harness's tests changed during their run: their pass is not recorded")
		return nil
	}
	return h.cache.recordPass(keys, b.from)
}

// CheckoutKeys answers the harness keys of the checkout that holds dir as it is now, and of
// its HEAD, building nothing.
func CheckoutKeys(ctx context.Context, dir string) (working, head HarnessKeys, err error) {
	root, err := git(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return working, head, err
	}
	t := toolchain{run: runner.ExecRunner{}}
	snap, err := loadHarnessHostSnapshot(ctx, t, root)
	if err != nil {
		return working, head, err
	}
	if working, _, err = harnessKeyWithSnapshot(ctx, root, "", snap); err != nil {
		return working, head, err
	}
	head, _, err = harnessKeyWithSnapshot(ctx, root, "HEAD", snap)
	return working, head, err
}

// binaryEnv names each binary's path for the gates, the key and the optimised daemon's profile.
func binaryEnv(key HarnessKey, path func(harnessBinary) string) map[string]string {
	env := map[string]string{
		"SOMEWHERE_HARNESS_KEY": key.Hex,
		HarnessProfileEnv:       key.Profile,
	}
	for _, bin := range key.binaries() {
		p := path(bin)
		if bin.Env != "" {
			env[bin.Env] = p
		}
	}
	return env
}

// PopulateHarness builds the harness of commit in the cache's own checkout, a worktree of the
// repository that holds dir, unless the cache has its key. A land calls it after it releases
// the queue's lock. The checkout's lock lets one build at a time use it; the key's lock makes
// a second build of the same key wait and reuse the first.
func PopulateHarness(ctx context.Context, dir, commit string, out io.Writer) (HarnessOutcome, error) {
	cache, err := DefaultHarnessCache(out)
	if err != nil {
		return HarnessOutcome{Result: HarnessFailed}, err
	}
	return cache.populate(ctx, toolchain{run: runner.ExecRunner{}}, dir, commit)
}

func (c *HarnessCache) populate(ctx context.Context, t toolchain, dir, commit string) (HarnessOutcome, error) {
	began := c.now()
	outcome := HarnessOutcome{Result: HarnessFailed}
	finish := func(err error) (HarnessOutcome, error) {
		outcome.MS = c.now().Sub(began).Milliseconds()
		return outcome, err
	}
	l, _, err := takeLock(ctx, c.lockPath("checkout"), func() {
		c.say("waiting for the harness build that is using the cache's checkout")
	})
	if err != nil {
		return finish(err)
	}
	defer func() { _ = l.release() }()
	outcome.WaitMS = c.now().Sub(began).Milliseconds()
	if commit, err = git(dir, "rev-parse", "--verify", commit+"^{commit}"); err != nil {
		return finish(err)
	}
	src, err := c.checkout(dir, commit)
	if err != nil {
		return finish(err)
	}
	keys, closure, err := harnessKey(ctx, t, src, commit)
	if err != nil {
		return finish(err)
	}
	key := keys.Binary
	outcome.Key, outcome.Tests = key.Hex, keys.Tests.Hex
	target := filepath.Join(c.Root, "target")
	b := harnessBuilder{run: targetRunner{Runner: t.run, target: target}, root: src, target: target, key: key, tree: keys.tree, closure: closure, out: c.Out, from: "commit " + commit}
	outcome.Result = HarnessCached
	if found, ok := c.lookup(key.Hex); ok {
		c.say("key %s of %.12s is in the cache, at %s: no binary to build", key.Short(), commit, found)
	} else {
		c.say("building key %s of %.12s in %s, forged with the %s profile", key.Short(), commit, src, key.Profile)
		buildBegan := c.now()
		found, built, err := c.Ensure(ctx, key, b.build, func() {
			c.say("waiting for another build of key %s", key.Short())
		})
		outcome.BuildMS = c.now().Sub(buildBegan).Milliseconds()
		if err != nil {
			outcome.Result = HarnessFailed
			return finish(err)
		}
		if built {
			outcome.Result = HarnessBuilt
		}
		c.say("key %s of %.12s: %s, in %s", key.Short(), commit, outcome.Result, found)
	}
	// The tests, under the key's shared lock, so the prune keeps the folder their pass goes in.
	_, release, ok, err := c.use(ctx, key.Hex)
	if err != nil {
		return finish(err)
	}
	if !ok {
		return finish(fmt.Errorf("key %s was stored but fails its check", key.Short()))
	}
	defer release()
	outcome.TestsResult = HarnessCached
	if c.passed(keys) {
		c.say("tests key %s of %.12s passed with these binaries: nothing to run", keys.Tests.Short(), commit)
		return finish(nil)
	}
	c.say("running forged's harness tests, tests key %s of %.12s", keys.Tests.Short(), commit)
	testsBegan := c.now()
	err = b.test(ctx)
	outcome.TestsMS = c.now().Sub(testsBegan).Milliseconds()
	if err != nil {
		outcome.TestsResult = HarnessFailed
		return finish(err)
	}
	outcome.TestsResult = HarnessTestsRan
	return finish(c.recordPass(keys, b.from))
}

// targetRunner runs cargo with the cache's own target folder, so a build after a land keeps
// its incremental state between lands and never touches a worktree's. It names the folder with
// --target-dir after the subcommand, not with CARGO_TARGET_DIR: sccache keys every compilation
// by the CARGO_ variables, so the variable would keep the cache's registry crates from every
// other build's (docs/contributing/README.md, "sccache for every build").
type targetRunner struct {
	runner.Runner
	target string
}

func (r targetRunner) Run(ctx context.Context, command runner.Command) (runner.Result, error) {
	if command.Name == "cargo" && len(command.Args) > 0 {
		command.Args = append([]string{command.Args[0], "--target-dir", r.target}, command.Args[1:]...)
	}
	return r.Runner.Run(ctx, command)
}

// checkout puts the cache's worktree at commit, adding it the first time. It is the cache's
// own: a forced checkout and a clean lose nothing of anyone's. The cache is the user's, so the
// worktree is the repository's own, src-<digest of its common git directory>: a second clone
// of the repository never touches the first one's. An older cache's src that is a worktree of
// this repository is used as it is.
func (c *HarnessCache) checkout(dir, commit string) (string, error) {
	src, err := c.srcDir(dir)
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(src, ".git")); err != nil {
		if err := os.MkdirAll(c.Root, 0o755); err != nil { // #nosec G301 -- the user's cache.
			return "", err
		}
		// --force takes the path back when a removed cache left the worktree registered.
		if _, err := git(dir, "worktree", "add", "-q", "--force", "--detach", src, commit); err != nil {
			return "", err
		}
		return src, nil
	}
	if _, err := git(src, "checkout", "-q", "--detach", "--force", commit); err != nil {
		return "", err
	}
	if _, err := git(src, "clean", "-q", "-d", "--force"); err != nil {
		return "", err
	}
	return src, nil
}

// HarnessRecord is the result of a lands.jsonl line that records the harness build after a
// land, written after the land's own line.
const HarnessRecord Result = "harness"

// harnessAfterLand runs the queue's harness build after a land whose record is written, and
// appends a line of its own with the outcome; a failure is printed and recorded, and the land
// stays landed.
func (q *Queue) harnessAfterLand(ctx context.Context, s state, landed Record) {
	if q.Harness == nil {
		return
	}
	began := q.now()
	outcome, err := q.Harness(ctx, q.Dir, landed.Head, q.Out)
	if outcome.Result == "" || err != nil {
		outcome.Result = HarnessFailed
	}
	if outcome.MS == 0 {
		outcome.MS = q.now().Sub(began).Milliseconds()
	}
	rec := Record{
		At: q.now().UTC(), Branch: landed.Branch, Lane: landed.Lane, Worktree: landed.Worktree,
		Base: landed.Base, Head: landed.Head, Commits: []string{}, Result: HarnessRecord,
		DurationMS: outcome.MS, Harness: &outcome,
	}
	if err != nil {
		rec.Detail = "the harness build after the land failed: " + err.Error()
		q.say("%s", rec.Detail)
	} else {
		ms := func(n int64) time.Duration {
			return (time.Duration(n) * time.Millisecond).Round(100 * time.Millisecond)
		}
		q.say("harness %s: key %.12s, tests %s: tests key %.12s, in %s (waited %s, build %s, tests %s)", outcome.Result, outcome.Key, outcome.TestsResult, outcome.Tests,
			time.Duration(outcome.MS)*time.Millisecond, ms(outcome.WaitMS), ms(outcome.BuildMS), ms(outcome.TestsMS))
	}
	if aerr := s.appendJSON(landsFile, rec); aerr != nil {
		q.say("record the harness build: %v", aerr)
	}
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// srcDir is the cache's worktree for the repository of the checkout dir.
func (c *HarnessCache) srcDir(dir string) (string, error) {
	common, err := git(dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(filepath.Clean(common)))
	src := filepath.Join(c.Root, "src-"+hex.EncodeToString(sum[:])[:16])
	if legacy := filepath.Join(c.Root, "src"); !exists(filepath.Join(src, ".git")) && exists(filepath.Join(legacy, ".git")) {
		if theirs, err := git(legacy, "rev-parse", "--path-format=absolute", "--git-common-dir"); err == nil && filepath.Clean(theirs) == filepath.Clean(common) {
			src = legacy
		}
	}
	return src, nil
}
