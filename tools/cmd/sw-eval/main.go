// Command forge-eval is the agent evaluation harness (agents.md, "Evaluation and release
// gates"): it runs the task files of internal/eval against a scratch forged-harness, the
// Rust daemon with the fake kind, started as a subprocess over each task's world, drives
// the shipped tool surfaces, the generated skills' forge mcp call and the MCP export, with
// the task's scripted agent or a model harness's hook, exports every run through the
// daemon and records the measures computed from those exports. It is a separate program
// from forge, as llm-review is, and is not part of the release.
//
//	forge-eval run [--all | --task <name>...] [--surface skills|mcp] [--trials 3]
//	               [--mode scripted|model --hook <command>] [--state <dir>]
//	               [--harness <forged-harness>] [--print-dir]
//	forge-eval report [--recompute] [<run directory>...]
//	forge-eval rescore --state <dir> [--tasks <dir>]
//	forge-eval scorecard --out <scorecard.jsonl> [<run directory>]
//	forge-eval compare [--fail-on-regression] [--threshold-pct 20] [-json] <baseline.jsonl> <candidate.jsonl>
//	forge-eval clean [--dry-run]
//
// compare aggregates two JSONL scorecards, forge-eval scorecard metric lines and live-eval
// rows (evals/README.md), across trials per task, environment and model, and prints the
// candidate's deltas; --fail-on-regression exits non-zero when the candidate regresses.
//
// rescore scores every run stored under a directory again with this build's oracle and the
// task files as they are now, and writes each run's new measures to rescored.json beside its
// record.json, which it never changes.
//
// A run writes one directory per task, surface, temperature and trial under
// <state>/<run>/, each with its record.json, the exports and the evidence they reference,
// and prints the report; with --print-dir it prints only <state>/<run>, for a caller that
// scores exactly this run. report and
// scorecard without a directory read the newest run folder, by the time it is named for,
// ignoring every other folder under the state directory. Cold runs start on a fresh store; each warm run follows its cold
// run on the store that run left, with the world reset to the task's setup and read again
// before the agent's first call.
//
// Runs share a host but nothing else. A run holds its state directory's lock, so a second
// run on the same --state is refused. Its scratch daemons live under a parent of its own in
// the temporary directory, forge-eval-<pid>-<random>, whose owner.lock it holds while it
// lives, and it removes only that parent. A run killed before its cleanup leaves its parent
// behind: forge-eval clean removes such parents and never a live run's. Remove scratch
// directories with it, not by name.
package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/version"
	"github.com/fairly-certain/somewhere/tools/internal/eval"
)

func main() { os.Exit(runMain()) }

func runMain() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sw-eval:", err)
		return 1
	}
	return 0
}

// defaultState is where runs are recorded: beside forged's own state, outside Git.
func defaultState() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".local", "state", "somewhere", "eval")
}

type names []string

func (n *names) String() string     { return strings.Join(*n, ",") }
func (n *names) Set(v string) error { *n = append(*n, v); return nil }

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: forge-eval run|report|rescore|scorecard|compare|clean")
	}
	switch args[0] {
	case "run":
		return runCommand(ctx, args[1:], stdout)
	case "report":
		return reportCommand(args[1:], stdout)
	case "rescore":
		return rescoreCommand(args[1:], stdout)
	case "scorecard":
		return scorecardCommand(args[1:], stdout)
	case "compare":
		return compareCommand(args[1:], stdout)
	case "clean":
		return cleanCommand(args[1:], stdout)
	}
	return fmt.Errorf("forge-eval has no command %q; it has run, report, rescore, scorecard, compare and clean", args[0])
}

func runCommand(ctx context.Context, args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval run", flag.ContinueOnError)
	all := flags.Bool("all", false, "Run every task file")
	var only names
	flags.Var(&only, "task", "Run this task; repeat for more")
	surface := flags.String("surface", "", "Run only this surface, skills or mcp; each task's own surfaces when empty")
	trials := flags.Int("trials", 3, "Trials per task, surface and temperature")
	deadline := flags.Duration("trial-deadline", defaultTrialDeadline, "How long a trial may last before its settle stops waiting and records what still runs")
	mode := flags.String("mode", eval.ModeScripted, "scripted, the task's own agent, or model, a hook command")
	hook := flags.String("hook", "", "The model harness's command, run with sh -c, in model mode")
	state := flags.String("state", defaultState(), "Where runs are recorded")
	binary := flags.String("harness", os.Getenv(harnessEnv), "The forged-harness binary, $"+harnessEnv+" by default")
	printDir := flags.Bool("print-dir", false, "Print only the run directory this run made, not the report; forge-eval report prints it")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *binary == "" {
		return errors.New("name the forged-harness binary with --harness or $" + harnessEnv + ": make eval-quick builds it")
	}
	if *all == (len(only) > 0) {
		return errors.New("name the tasks with --task, or run them all with --all")
	}
	if (*mode == eval.ModeModel) != (*hook != "") || (*mode != eval.ModeModel && *mode != eval.ModeScripted) {
		return errors.New("--mode is scripted, or model with a --hook command")
	}
	tasks, dataset, err := eval.Tasks()
	if err != nil {
		return err
	}
	if !*all {
		for _, name := range only {
			if !slices.ContainsFunc(tasks, func(t eval.Task) bool { return t.Name == name }) {
				return fmt.Errorf("no task %s", name)
			}
		}
		tasks = slices.DeleteFunc(tasks, func(t eval.Task) bool { return !slices.Contains(only, t.Name) })
	}
	pins, err := eval.BuildPins(dataset)
	if err != nil {
		return err
	}
	if pins.Daemon, err = harnessBuild(ctx, *binary); err != nil {
		return err
	}
	// One run records into a state directory at a time: two would share its newest run
	// directory, which report and scorecard read by default.
	if err := os.MkdirAll(*state, 0o700); err != nil {
		return err
	}
	held, err := lock(filepath.Join(*state, stateLock))
	if errors.Is(err, errLocked) {
		return fmt.Errorf("another forge-eval run is recording into %s; give this run its own --state: %w", *state, err)
	}
	if err != nil {
		return err
	}
	defer func() { _ = held.Close() }()
	h := harness{binary: *binary, mode: *mode, hook: *hook, trials: *trials, surface: *surface, pins: pins, log: os.Stderr, deadline: *deadline}
	dir, err := newRunDir(*state)
	if err != nil {
		return err
	}
	records, err := h.runAll(ctx, tasks, dir)
	if err != nil {
		return err
	}
	// A caller that scores the run reads its directory from here, never by listing the
	// state directory, where other folders may sort after it.
	if *printDir {
		_, err := fmt.Fprintln(stdout, dir)
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%d runs recorded under %s\n\n", len(records), dir)
	return eval.Report(stdout, eval.Summarise(records))
}

// stateLock is the lock file a run holds in its state directory while it records there.
const stateLock = "forge-eval.lock"

// runDirLayout is the time a run's directory is named for.
const runDirLayout = "20060102T150405Z"

// newRunDir makes a run's directory under state, named for the time, a run of the same
// second taking the next suffix: a run never writes into another's directory.
func newRunDir(state string) (string, error) {
	name := time.Now().UTC().Format(runDirLayout)
	for n := 1; ; n++ {
		dir := filepath.Join(state, name)
		if n > 1 {
			dir = fmt.Sprintf("%s-%d", dir, n)
		}
		err := os.Mkdir(dir, 0o700)
		if !errors.Is(err, os.ErrExist) {
			return dir, err
		}
	}
}

// cleanCommand removes the scratch parents of runs that no longer live: those whose owner
// lock no process holds, as a run killed before its own cleanup leaves. A live run's
// parent, or one whose owner wrote in the last minute or that was made in it and is perhaps
// not locked yet, stays, whoever asks. Neither a dry run nor a real one writes to a parent
// it keeps, so a dry run never makes a parent look younger to the clean after it.
func cleanCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval clean", flag.ContinueOnError)
	dryRun := flags.Bool("dry-run", false, "Name what would be removed and remove nothing")
	if err := flags.Parse(args); err != nil {
		return err
	}
	parents, err := filepath.Glob(filepath.Join(os.TempDir(), scratchPrefix+"*"))
	if err != nil {
		return err
	}
	var errs []error
	for _, parent := range parents {
		info, err := os.Lstat(parent)
		if err != nil || !info.IsDir() {
			continue
		}
		owner, age, err := probe(filepath.Join(parent, ownerFile), info)
		if errors.Is(err, errLocked) {
			_, _ = fmt.Fprintf(stdout, "in use: %s\n", parent)
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch {
		case age < time.Minute:
		case *dryRun:
			_, _ = fmt.Fprintf(stdout, "would remove: %s\n", parent)
		default:
			_, _ = fmt.Fprintf(stdout, "removed: %s\n", parent)
			errs = append(errs, os.RemoveAll(parent))
		}
		if owner != nil {
			errs = append(errs, owner.Close())
		}
	}
	return errors.Join(errs...)
}

// probe takes the lock of a parent's owner file at path without writing anything, so a dry
// run leaves every parent as it found it, and answers how long ago the parent's owner last
// wrote: the owner file's modified time, which only lock writes, or the parent's own when
// its run ended before it locked one. A parent with no owner file has no lock to hold, and
// its file stays uncreated.
func probe(path string, parent os.FileInfo) (*os.File, time.Duration, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0) // #nosec G304 -- an owner file under a scratch parent's name.
	if errors.Is(err, os.ErrNotExist) {
		return nil, time.Since(parent.ModTime()), nil
	}
	if err != nil {
		return nil, 0, err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor fits an int.
		closeErr := f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, 0, fmt.Errorf("%s is %w", path, errLocked)
		}
		return nil, 0, errors.Join(err, closeErr)
	}
	info, err := f.Stat()
	if err != nil {
		return nil, 0, errors.Join(err, f.Close())
	}
	return f, time.Since(info.ModTime()), nil
}

func reportCommand(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("forge-eval report", flag.ContinueOnError)
	recompute := flags.Bool("recompute", false, "Compute each record's measures again from its exports and fail on a difference")
	if err := flags.Parse(args); err != nil {
		return err
	}
	dirs := flags.Args()
	if len(dirs) == 0 {
		latest, err := latestRun(defaultState())
		if err != nil {
			return err
		}
		dirs = []string{latest}
	}
	var all []eval.Record
	for _, dir := range dirs {
		records, runDirs, err := eval.ReadRecords(dir)
		if err != nil {
			return err
		}
		if *recompute {
			if err := recomputeAll(records, runDirs); err != nil {
				return err
			}
		}
		all = append(all, records...)
	}
	if len(all) == 0 {
		return fmt.Errorf("no records under %s", strings.Join(dirs, ", "))
	}
	return eval.Report(stdout, eval.Summarise(all))
}

// recomputeAll computes each record's measures from its exports alone and compares them.
func recomputeAll(records []eval.Record, dirs []string) error {
	tasks, _, err := eval.Tasks()
	if err != nil {
		return err
	}
	var errs []error
	for i, r := range records {
		j := slices.IndexFunc(tasks, func(t eval.Task) bool { return t.Name == r.Task })
		if j < 0 {
			errs = append(errs, fmt.Errorf("%s: no task %s in this build", dirs[i], r.Task))
			continue
		}
		if tasks[j].Digest != r.Pins.Task {
			errs = append(errs, fmt.Errorf("%s: task %s changed since the run (%s, now %s)", dirs[i], r.Task, r.Pins.Task, tasks[j].Digest))
			continue
		}
		m, err := eval.Measure(dirs[i], tasks[j], r.Principal)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", dirs[i], err))
			continue
		}
		if !m.Equal(r.Measures) {
			errs = append(errs, fmt.Errorf("%s: the measures computed from its exports differ from the record", dirs[i]))
		}
	}
	return errors.Join(errs...)
}

// latestRun is the newest run directory under state.
func latestRun(state string) (string, error) {
	entries, err := os.ReadDir(state)
	if err != nil {
		return "", err
	}
	type named struct {
		name   string
		at     time.Time
		suffix int
	}
	var runs []named
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		// Only a folder newRunDir made is a run: a time, and a suffix after the first of a
		// second. Folders people keep beside the runs, such as validate-standalone, are not.
		stamp, rest, _ := strings.Cut(e.Name(), "-")
		at, err := time.Parse(runDirLayout, stamp)
		suffix := 1
		if rest != "" {
			suffix, err = strconv.Atoi(rest)
		}
		if err == nil && suffix >= 1 {
			runs = append(runs, named{e.Name(), at, suffix})
		}
	}
	if len(runs) == 0 {
		return "", fmt.Errorf("no runs under %s", state)
	}
	newest := slices.MaxFunc(runs, func(a, b named) int {
		return cmp.Or(a.at.Compare(b.at), cmp.Compare(a.suffix, b.suffix))
	})
	return filepath.Join(state, newest.name), nil
}

// harnessBuild names the daemon a run measures: the harness's own build stamp, and this
// forge-eval's, whose Go the surfaces run.
func harnessBuild(ctx context.Context, binary string) (string, error) {
	//nolint:forbidigo // debt(process): reads the harness binary's version
	out, err := exec.CommandContext(ctx, binary, "--version").Output() // #nosec G204 G702 -- the harness binary the eval target built.
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", binary, err)
	}
	var stamp struct {
		Command string `json:"command"`
		Version string `json:"version"`
		Commit  string `json:"commit"`
	}
	if err := json.Unmarshal(out, &stamp); err != nil {
		return "", fmt.Errorf("%s --version printed %q: %w", binary, out, err)
	}
	return fmt.Sprintf("%s %s %s (forge-eval %s)", stamp.Command, stamp.Version, stamp.Commit, versionString()), nil
}

// versionString is this build's version and VCS revision, with +dirty when the tree it
// was built from had changes.
func versionString() string {
	text := version.Version
	if info, ok := debug.ReadBuildInfo(); ok {
		var revision, modified string
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				revision = s.Value
			case "vcs.modified":
				modified = s.Value
			}
		}
		if len(revision) > 12 {
			revision = revision[:12]
		}
		if revision != "" {
			text += " " + revision
			if modified == "true" {
				text += "+dirty"
			}
		}
	}
	return text
}
