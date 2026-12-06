// Command sw-checks runs the quick check tiers for the change in this checkout
// (quality-loop.md, Q2, "The check tiers"): make smoke, the few-minute check for every
// change, and make targeted, the check for a finished feature. Each first says what it
// chose and why, then runs it by groups: the cheap checks first, then the Rust and Go halves at
// once, then the make targets. A critical step's failure ends the running steps and leaves the
// rest not run; any other failure is collected, and the run ends with a summary of every step
// that did not pass. SIGINT, SIGTERM and SIGHUP end the running steps' process groups. The change is the files that
// differ from the merge base with origin/main, or with --base, in commits and in the working
// tree, untracked files included. In a lane's worktree, one with a sw-lane file in its git
// directory, the merge base is with the local main instead. --plan prints the choice and runs
// nothing; with --outputs FILE it also appends Somewhere CI's scope, code= and mac=, to FILE in
// GitHub's output format. sw-checks go-test-times writes the table of Go test times that
// smoke's importer budget reads, from go test -json on its standard input.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/atomicfile"
	"github.com/fairly-certain/somewhere/tools/internal/checktier"
	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
)

func main() {
	// The merge queue runs smoke as a child and ends it with SIGTERM; the steps' process
	// groups end with it.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	err := run(ctx, os.Args[1:], os.Stdin, os.Stdout)
	stop()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sw-checks:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, stdin io.Reader, out io.Writer) error {
	if len(args) > 0 && args[0] == "go-test-times" {
		return goTestTimes(args[1:], stdin, out)
	}
	if len(args) == 0 || (args[0] != string(checktier.Check) && args[0] != string(checktier.Smoke) && args[0] != string(checktier.Targeted)) {
		return errors.New("usage: sw-checks check|smoke|targeted [--base REF] [--plan [--outputs FILE]] [--golangci-lint VERSION] [--typos VERSION] [--ast-grep VERSION], or sw-checks go-test-times --commit C --load L --out FILE RUN.json [RUN.json]")
	}
	tier := checktier.Tier(args[0])
	flags := flag.NewFlagSet(args[0], flag.ContinueOnError)
	base := flags.String("base", "", "measure the change from the merge base with this revision; by default origin/main, or main without it, and main in a lane's worktree")
	planOnly := flags.Bool("plan", false, "print the plan and run nothing")
	outputs := flags.String("outputs", "", "with --plan, append Forge CI's scope, code= and mac=, to this file in GitHub's output format")
	golangci := flags.String("golangci-lint", "", "the golangci-lint version cli/Makefile pins")
	typos := flags.String("typos", "", "the typos version cli/Makefile pins")
	astGrep := flags.String("ast-grep", "", "the ast-grep version cli/Makefile pins")
	if err := flags.Parse(args[1:]); err != nil {
		return err
	}
	if *outputs != "" && !*planOnly {
		return errors.New("--outputs needs --plan")
	}
	trace := newTracer(os.Getenv(TraceEnv) == "1", os.Stderr)
	ctx = withTracer(ctx, trace)
	began := time.Now()
	defer trace.since("forge-checks in all, from its start", began)
	root, err := output(ctx, "", "git", "rev-parse", "--show-toplevel")
	if err != nil {
		return err
	}
	phase := time.Now()
	in, mergeBase, waitRatchet, err := collect(ctx, root, *base, tier, *planOnly)
	if err != nil {
		if waitRatchet != nil {
			_ = waitRatchet(io.Discard)
		}
		return err
	}
	trace.since("plan: read the change, the crates and the packages", phase)
	phase = time.Now()
	for _, pin := range []struct {
		into     *string
		variable string
	}{{golangci, "GOLANGCI_LINT_VERSION"}, {typos, "TYPOS_VERSION"}, {astGrep, "AST_GREP_VERSION"}} {
		if *pin.into == "" {
			if *pin.into, err = makeVariable(root, pin.variable); err != nil {
				if waitRatchet != nil {
					_ = waitRatchet(io.Discard)
				}
				return err
			}
		}
	}
	_, shellcheck := exec.LookPath("shellcheck")
	bunPath, _ := exec.LookPath("bun")
	if bunPath == "" {
		if home, err := os.UserHomeDir(); err == nil {
			candidate := filepath.Join(home, ".bun", "bin", "bun")
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				bunPath = candidate
			}
		}
	}
	in.Tools = checktier.Tools{GolangciLint: *golangci, Typos: *typos, AstGrep: *astGrep, Shellcheck: shellcheck == nil, Bun: bunPath}
	if in.GoTimes, err = checktier.GoTimes(); err != nil {
		if waitRatchet != nil {
			_ = waitRatchet(io.Discard)
		}
		return err
	}
	in.FullImporters = os.Getenv(checktier.FullImportersEnv) == "1"
	in.CargoTargetDir = strings.TrimSpace(os.Getenv("CARGO_TARGET_DIR"))
	plan := checktier.Choose(tier, in)
	printPlan(out, plan)
	trace.since("plan: the pins, the Go times, the choice and its lines", phase)
	if *planOnly {
		if *outputs != "" {
			return writeOutputs(*outputs, checktier.ChooseCI(in), out)
		}
		return nil
	}
	if waitRatchet != nil {
		if err := waitRatchet(out); err != nil {
			return err
		}
	} else if err := ratchetPreflight(ctx, tier, *planOnly, root, mergeBase, out); err != nil {
		return err
	}
	if checktier.PlanNeedsRustPreflight(plan.Steps) {
		// Before any build: a Linux host without the linker the Cargo configuration names would
		// otherwise fail at the first link, deep in the compile step.
		phase = time.Now()
		if err := checktier.LinkerPreflight(root, runtime.GOOS, runtime.GOARCH, exec.LookPath); err != nil {
			return err
		}
		trace.since("preflight: the linker", phase)
		phase = time.Now()
		// And a user-wide rustc wrapper that no longer runs would fail every Cargo step.
		if err := checktier.WrapperPreflight(ctx, checktier.CargoHome(os.LookupEnv), os.LookupEnv, func(ctx context.Context, name string, args ...string) error {
			_, err := output(ctx, root, name, args...)
			return err
		}); err != nil {
			return err
		}
		trace.since("preflight: the rustc wrapper", phase)
	}
	phase = time.Now()
	ok := execute(ctx, tier, plan.Steps, out, trace.step(execStep(root, stepWaitDelay)))
	trace.since("steps, in all", phase)
	if !ok {
		if ctx.Err() != nil {
			return fmt.Errorf("%s interrupted", tier)
		}
		return fmt.Errorf("%s failed", tier)
	}
	return nil
}

// printPlan says what the plan chose and why, then each step as [n/N] group kind: why:
// command, then the live gates it names and does not run.
func printPlan(out io.Writer, plan checktier.Plan) {
	for _, line := range plan.Said {
		_, _ = fmt.Fprintf(out, "%s: %s\n", plan.Tier, line)
	}
	for i, step := range plan.Steps {
		_, _ = fmt.Fprintf(out, "%s: [%d/%d] %s %s: %s: %s\n", plan.Tier, i+1, len(plan.Steps), step.Group, step.Kind(), step.Why, step.Command())
	}
	for _, line := range plan.Suggest {
		_, _ = fmt.Fprintf(out, "%s: for the owner to approve, not run: %s\n", plan.Tier, line)
	}
}

// writeOutputs appends the CI scope to file as GitHub's step outputs, code= and mac=, and
// says why on out.
func writeOutputs(file string, scope checktier.CIScope, out io.Writer) error {
	for _, line := range scope.Why {
		_, _ = fmt.Fprintf(out, "ci: %s\n", line)
	}
	// GitHub's output file is appended to, one name=value a line, by every step of the job.
	f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G304 G703 -- the output file the workflow names.
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "code=%t\nmac=%t\n", scope.Code, scope.Mac)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// goTestTimes writes the table of Go test times from go test -json on in.
func goTestTimes(args []string, in io.Reader, out io.Writer) error {
	flags := flag.NewFlagSet("go-test-times", flag.ContinueOnError)
	slow := flags.Float64("slow", 0, "print the packages of the go test -json run on standard input whose tests took over this many seconds, and write nothing")
	commit := flags.String("commit", "", "the commit the times were measured at")
	load := flags.String("load", "", "the host's load average during the measurement")
	file := flags.String("out", "", "the table to write")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *slow > 0 {
		pkgs, err := checktier.SlowPackages(in, *slow)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, strings.Join(pkgs, " "))
		return err
	}
	if *commit == "" || *file == "" || flags.NArg() == 0 {
		return errors.New("go-test-times needs --commit, --out and one or more go test -json files")
	}
	var runs []io.Reader
	for _, name := range flags.Args() {
		data, err := os.ReadFile(name) // #nosec G304 -- a go test -json file the make target names.
		if err != nil {
			return err
		}
		runs = append(runs, bytes.NewReader(data))
	}
	times, err := checktier.MeasureGoTimes(*commit, runs...)
	if err != nil {
		return err
	}
	if len(times) == 0 {
		return errors.New("go-test-times: the input names no package's time")
	}
	data, err := json.MarshalIndent(checktier.GoTimesTable{Commit: *commit, Load: *load, Packages: times}, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicfile.Write(*file, append(data, '\n'), 0o644, 0o755); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "go-test-times: %d packages measured at %s, load %s, written to %s\n", len(times), *commit, *load, *file)
	return nil
}

// ratchetPreflight runs the fast working-tree static-debt ratchet before any build in smoke and
// targeted tiers (never in check or --plan), catching debt/exempt/bound/poll/known-failure
// regressions above cli/testdata/scorecard/thresholds.json before spending time compiling.
func ratchetPreflight(ctx context.Context, tier checktier.Tier, planOnly bool, root, mergeBase string, out io.Writer) error {
	if planOnly || mergeBase == "" || (tier != checktier.Smoke && tier != checktier.Targeted) {
		return nil
	}
	if os.Getenv(landqueue.SkipRatchetEnv) == "1" {
		return nil
	}
	phase := time.Now()
	if err := landqueue.CheckWorkingTreeRatchet(ctx, root, mergeBase, out); err != nil {
		return err
	}
	tracerOf(ctx).since("preflight: static-debt ratchet", phase)
	return nil
}

const emptyTreeSHA = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"

// collect reads the change, the workspace and the Go packages, and for targeted what its
// narrowings read: the dep-info when a crate's tests/ changed, the lock and the resolve when
// Cargo.lock changed. It also returns the resolved merge-base SHA and an optional waiter for
// the static-debt ratchet preflight started concurrently with metadata collection.
func collect(ctx context.Context, root, base string, tier checktier.Tier, planOnly bool) (checktier.Inputs, string, func(io.Writer) error, error) {
	var in checktier.Inputs
	ref, why, err := baseRef(ctx, root, base)
	if err != nil {
		return in, "", nil, err
	}
	var mergeBase string
	if ref == emptyTreeSHA {
		mergeBase = emptyTreeSHA
		in.Base = "4b825dc6, the empty tree (initial push), in commits and in the working tree"
	} else {
		mergeBase, err = output(ctx, root, "git", "merge-base", "HEAD", ref)
		if err != nil {
			return in, "", nil, fmt.Errorf("the merge base with %s: %w", ref, err)
		}
		in.Base = fmt.Sprintf("%.8s, the merge base with %s, in commits and in the working tree", mergeBase, why)
	}
	if in.Changed, err = changedFiles(ctx, root, mergeBase); err != nil {
		return in, "", nil, err
	}
	in.Exists = func(path string) bool {
		info, err := os.Stat(filepath.Join(root, path))
		return err == nil && info.Mode().IsRegular()
	}
	in.ReadDir = func(dir string) ([]string, error) {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(entries))
		for _, entry := range entries {
			names = append(names, entry.Name())
		}
		return names, nil
	}
	in.GOOS = runtime.GOOS

	// Overlap the static-debt ratchet preflight with cargo metadata and go list so it
	// finishes off the critical path; its output is flushed after printPlan.
	var waitRatchet func(io.Writer) error
	if !planOnly && mergeBase != "" && (tier == checktier.Smoke || tier == checktier.Targeted) && os.Getenv(landqueue.SkipRatchetEnv) != "1" {
		var ratchetBuf bytes.Buffer
		var ratchetErr error
		ratchetDone := make(chan struct{})
		go func() {
			defer close(ratchetDone)
			ratchetErr = ratchetPreflight(ctx, tier, false, root, mergeBase, &ratchetBuf)
		}()
		waitRatchet = func(w io.Writer) error {
			<-ratchetDone
			if ratchetBuf.Len() > 0 && w != nil {
				_, _ = w.Write(ratchetBuf.Bytes())
			}
			return ratchetErr
		}
	}

	// cargo metadata (only when Rust crates or workspace files changed) and go list (only for
	// affected Go modules, in parallel) run at once.
	var pkgErr, crateErr error
	var target string
	var wg sync.WaitGroup
	var mods []checktier.GoModule
	if tier == checktier.Check {
		mods = checktier.DirectGoModules(in.Changed)
	} else {
		mods = checktier.AffectedGoModules(in.Changed)
	}
	if len(mods) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in.Packages, pkgErr = packages(ctx, root, mods)
		}()
	}
	if checktier.NeedsCrates(root, in.Changed) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in.Crates, target, crateErr = crates(ctx, root)
		}()
	}
	wg.Wait()
	if crateErr != nil {
		return in, "", waitRatchet, crateErr
	}
	if pkgErr != nil || tier != checktier.Targeted {
		return in, mergeBase, waitRatchet, pkgErr
	}
	if checktier.TestsChanged(in.Crates, in.Changed) {
		in.DepInfo = depInfo(root, target, in.Crates)
	}
	if slices.Contains(in.Changed, "Cargo.lock") {
		in.Lock, in.LockWhy = lockChange(ctx, root, mergeBase)
	}
	return in, mergeBase, waitRatchet, nil
}

// depInfo reads every dep-info file of the debug build units under target, by package and
// unit: target/debug/build/<package>/<hash>/out/<unit>-<hash>.d, with each unit's newest
// file's time, and by crate the newest time of its manifest, build script and src/ files.
// A missing folder reads as none.
func depInfo(root, target string, crates []checktier.Crate) *checktier.DepInfo {
	info := &checktier.DepInfo{Units: map[string]string{}, Built: map[string]time.Time{}, Sources: map[string]time.Time{}}
	for _, c := range crates {
		newer := func(path string) {
			if st, err := os.Stat(path); err == nil && st.ModTime().After(info.Sources[c.Name]) {
				info.Sources[c.Name] = st.ModTime()
			}
		}
		dir := filepath.Join(root, c.Dir)
		newer(filepath.Join(dir, "Cargo.toml"))
		newer(filepath.Join(dir, "build.rs"))
		_ = filepath.WalkDir(filepath.Join(dir, "src"), func(path string, d fs.DirEntry, err error) error {
			if err == nil {
				newer(path)
			}
			return nil
		})
	}
	files, _ := filepath.Glob(filepath.Join(target, "debug", "build", "*", "*", "out", "*.d"))
	for _, f := range files {
		data, err := os.ReadFile(f) // #nosec G304 -- Cargo's own dep-info under the target folder.
		if err != nil {
			continue
		}
		pkg := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(f))))
		unit := strings.TrimSuffix(filepath.Base(f), ".d")
		if i := strings.LastIndex(unit, "-"); i > 0 {
			unit = unit[:i]
		}
		info.Units[pkg+"/"+unit] += string(data) + "\n"
		if st, err := os.Stat(f); err == nil && st.ModTime().After(info.Built[pkg+"/"+unit]) {
			info.Built[pkg+"/"+unit] = st.ModTime()
		}
	}
	return info
}

// lockChange reads a change to Cargo.lock: the packages whose entries differ from the merge
// base's, and the resolve of every feature and platform, offline. It answers why not when
// either cannot be read.
func lockChange(ctx context.Context, root, mergeBase string) (*checktier.LockChange, string) {
	base, err := output(ctx, root, "git", "show", mergeBase+":Cargo.lock")
	if err != nil {
		return nil, "the base has no Cargo.lock to compare"
	}
	now, err := os.ReadFile(filepath.Join(root, "Cargo.lock")) // #nosec G304 -- the checkout's own lock file.
	if err != nil {
		return nil, "Cargo.lock cannot be read: " + err.Error()
	}
	changed, err := checktier.DiffLock(base, string(now))
	if err != nil {
		return nil, err.Error()
	}
	meta, err := output(ctx, root, "cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--all-features")
	if err != nil {
		return nil, "cargo metadata --all-features failed: " + err.Error()
	}
	graph, members, err := checktier.ParseResolve([]byte(meta))
	if err != nil {
		return nil, err.Error()
	}
	return &checktier.LockChange{Changed: changed, Graph: graph, Members: members}, ""
}

// changedFiles are the files that differ from mergeBase, in commits, in the index and in the
// working tree, untracked files included, sorted. A rename is its two paths, the old and the
// new (--no-renames): a document moved out of the embedded assets changes the assets.
func changedFiles(ctx context.Context, root, mergeBase string) ([]string, error) {
	var diff, untracked string
	var diffErr, untrackedErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		diff, diffErr = output(ctx, root, "git", "diff", "--no-renames", "--name-only", mergeBase)
	}()
	go func() {
		defer wg.Done()
		untracked, untrackedErr = output(ctx, root, "git", "ls-files", "--others", "--exclude-standard")
	}()
	wg.Wait()
	if diffErr != nil {
		return nil, diffErr
	}
	if untrackedErr != nil {
		return nil, untrackedErr
	}
	var changed []string
	seen := map[string]bool{}
	for _, line := range strings.Split(diff, "\n") {
		if line = strings.TrimSpace(line); line != "" && !seen[line] {
			seen[line] = true
			changed = append(changed, line)
		}
	}
	// An untracked path is a change when it is a file: a symbolic link to a shared target
	// folder, which the ignore rule for target/ does not match, is not.
	for _, line := range strings.Split(untracked, "\n") {
		info, err := os.Lstat(filepath.Join(root, line))
		if line = strings.TrimSpace(line); line != "" && !seen[line] && err == nil && info.Mode().IsRegular() {
			seen[line] = true
			changed = append(changed, line)
		}
	}
	sort.Strings(changed)
	return changed, nil
}

// baseRef is the revision the change is measured from, and how to name it. base wins when it
// is given. A lane's worktree, whose git directory holds the forge-lane file that forge-worktree
// writes, lands on the local main through the merge queue, so its change is measured from the
// local main. Elsewhere it is origin/main, or main when there is no origin/main.
func baseRef(ctx context.Context, root, base string) (ref, why string, err error) {
	if base != "" {
		return base, base, nil
	}
	gitDir, err := output(ctx, root, "git", "rev-parse", "--absolute-git-dir")
	if err != nil {
		return "", "", err
	}
	if _, err := os.Stat(filepath.Join(gitDir, "sw-lane")); err == nil {
		return "main", "the local main, as this worktree has a sw-lane file", nil
	}
	if _, err := output(ctx, root, "git", "rev-parse", "--verify", "--quiet", "origin/main"); err == nil {
		return "origin/main", "origin/main", nil
	}
	return "main", "main", nil
}

// crates reads the workspace's members and its target folder from cargo metadata.
func crates(ctx context.Context, root string) ([]checktier.Crate, string, error) {
	text, err := output(ctx, root, "cargo", "metadata", "--format-version", "1", "--no-deps", "--locked")
	if err != nil {
		return nil, "", err
	}
	var meta struct {
		TargetDirectory string `json:"target_directory"`
	}
	if err := json.Unmarshal([]byte(text), &meta); err != nil {
		return nil, "", fmt.Errorf("cargo metadata: %w", err)
	}
	crates, err := checktier.ParseMetadata(root, []byte(text))
	return crates, meta.TargetDirectory, err
}

// packages reads the given Go modules' packages concurrently from go list, returning them in
// deterministic module order.
func packages(ctx context.Context, root string, mods []checktier.GoModule) ([]checktier.Package, error) {
	results := make([][]checktier.Package, len(mods))
	errs := make([]error, len(mods))
	var wg sync.WaitGroup
	for i, mod := range mods {
		wg.Add(1)
		go func(idx int, m checktier.GoModule) {
			defer wg.Done()
			text, err := output(ctx, filepath.Join(root, filepath.FromSlash(m.Dir)), "go", "list", "-e", "-json=ImportPath,Dir,Imports,TestImports,XTestImports,Deps", "./...")
			if err != nil {
				errs[idx] = err
				return
			}
			var modPkgs []checktier.Package
			decoder := json.NewDecoder(strings.NewReader(text))
			for decoder.More() {
				var p struct {
					ImportPath   string   `json:"ImportPath"`
					Dir          string   `json:"Dir"`
					Imports      []string `json:"Imports"`
					TestImports  []string `json:"TestImports"`
					XTestImports []string `json:"XTestImports"`
					Deps         []string `json:"Deps"`
				}
				if err := decoder.Decode(&p); err != nil {
					errs[idx] = fmt.Errorf("go list (%s): %w", m.Dir, err)
					return
				}
				dir, err := filepath.Rel(root, p.Dir)
				if err != nil {
					errs[idx] = err
					return
				}
				modPkgs = append(modPkgs, checktier.Package{
					Path: p.ImportPath, Dir: filepath.ToSlash(dir),
					Imports: append(append(p.Imports, p.TestImports...), p.XTestImports...),
					Deps:    p.Deps,
				})
			}
			results[idx] = modPkgs
		}(i, mod)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	var out []checktier.Package
	for _, modPkgs := range results {
		out = append(out, modPkgs...)
	}
	return out, nil
}

// makeVariable reads a tool's pinned version from root Makefile, as the pre-commit hook does.
func makeVariable(root, name string) (string, error) {
	text, err := os.ReadFile(filepath.Join(root, "Makefile")) // #nosec G304 -- the checkout's own Makefile.
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(text), "\n") {
		if value, ok := strings.CutPrefix(line, name+" ?= "); ok {
			return strings.TrimSpace(value), nil
		}
	}
	return "", fmt.Errorf("makefile pins no %s", name)
}

// output runs a command in dir and answers its standard output, trimmed.
func output(ctx context.Context, dir, name string, args ...string) (string, error) {
	//nolint:forbidigo // debt(process): reads git, cargo or go output for the plan
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 G702 -- fixed tools: git, cargo and go.
	defer traceCommand(ctx, time.Now(), name, args)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stdout.String()), nil
}
