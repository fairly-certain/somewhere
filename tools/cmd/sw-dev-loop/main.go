// Command forge-dev-loop measures the four measures of the development loop plan
// (docs/contributing/gates.md, "Measures") and appends one scorecard line
// for each, under the run kind dev-loop, to SCORECARD.
//
//	forge-dev-loop [--commit REV] [--reviews FILE] [--lands FILE] [--smoke=false] [--runs N]
//		[--rust-junit FILE]... [--go-json FILE]... [--thresholds FILE] [--history FILE] SCORECARD
//
// The static-catchable fix count is the newest review in the reviews file, a manual
// classification that a later review adds to. The share of fix and test commits counts the
// conventional-commit prefixes of the commits in the 7 days that end at REV's commit time, so
// a commit always gives the same share; a shallow clone or an empty window is refused. The
// smoke times run make smoke BASE=HEAD N times over: twice on the clean working tree,
// then twice with a one-line comment added to a family crate, which the command removes again.
// Each run's lines carry its number, and the check judges each smoke time on its best run, as
// the quick gate's latencies are (F170). --smoke=false skips them. Parallel work reads the
// merge queue's lands.jsonl that --lands names: the worktrees that landed a commit in the 24
// hours to REV's commit time, never fewer than one, and beside them the faults of that day: lock
// waits over a minute, recoveries that could not restore a branch and branches that changed
// during their check. With no file both lines say one stream and no fault. The marked-site
// counts read the tracked Rust and Go files of the working tree for the marks of the phase 2
// lints, a line for each class, and the exemptions and bounds apart (marks.go), and the polls on
// the wall clock in the Go test code (polls.go). The suite times read each
// nextest JUnit report --rust-junit names and each go test -json output --go-json names, and
// write a line for each suite over 5 s or with a threshold in --thresholds, judged on its best
// report (suites.go). The test lines count the lines and tests of the tracked test code, Rust,
// Go and the Go gates apart (testlines.go); with --history each shows its change since the
// newest earlier run that recorded it. quality.known_failures counts the entries of the known-failures list
// beside the thresholds, after checking that each finding is open and each metric has a
// threshold, so the list cannot grow past its ceiling unseen.
//
//	forge-dev-loop mutants --commit COMMIT [--trial] [--missed FILE] OUTCOMES SCORECARD
//
// records the weekly mutants report from cargo-mutants' outcomes.json instead (mutants.go).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// The metrics, one per measure, and the smoke time with no change beside them.
const (
	metricCatchable      = "devloop.fix.static_catchable"
	metricRepairShare    = "devloop.commits.fix_test_share"
	metricSmokeFamily    = "devloop.smoke.family_line"
	metricSmokeFamilyRe  = "devloop.smoke.family_line.rerun"
	metricSmokeNone      = "devloop.smoke.no_change"
	metricSmokeNoneRerun = "devloop.smoke.no_change.rerun"
	metricParallel       = "devloop.parallel.agents"
	metricFaults         = "devloop.parallel.faults"
)

// metrics are every metric a measurement with the smoke times writes and each has a threshold.
var metrics = []string{metricCatchable, metricRepairShare, metricSmokeNone, metricSmokeNoneRerun, metricSmokeFamily, metricSmokeFamilyRe, metricParallel, metricFaults, scorecard.MetricKnownFailures}

// shareWindow is the span the commit share counts, ending at the measured commit.
const shareWindow = 7 * 24 * time.Hour

// familyFile is the file the one-line smoke time edits, relative to the repository root.
const familyFile = "families/pools/src/lib.rs"

// timingEdit is the line added to familyFile for the one-line smoke time. A run that was
// killed before it removed the line leaves it behind, and the next run removes it.
const timingEdit = "// forge-dev-loop: a one-line edit to time smoke; removed when the timing ends\n"

const (
	defaultReviews    = "tools/testdata/scorecard/defect-reviews.json"
	defaultThresholds = "tools/testdata/scorecard/thresholds.json"
)

// review is one classification of fix commits by the defect class a static check could catch.
type review struct {
	Date       string         `json:"date"`
	Method     string         `json:"method"`
	WindowDays int            `json:"window_days"`
	FixCommits int            `json:"fix_commits"`
	Catchable  int            `json:"catchable"`
	Classes    map[string]int `json:"classes"`
}

// deps are what a measurement reads from outside: git, a timed smoke run, the edit of the
// family file, which returns the function that undoes it, and the removal of an edit a killed
// run left behind, which says whether there was one. lands is the merge queue's lands.jsonl,
// or empty. read reads a file by its path from the repository root. suites are the test
// reports the suite times read, and tracked says whether a suite metric has a threshold.
// known is the count of the known failures (scorecard.KnownFailures).
type deps struct {
	known   int
	lands   string
	suites  suiteReports
	tracked func(metric string) bool
	git     func(args ...string) (string, error)
	read    func(name string) ([]byte, error)
	smoke   func() (time.Duration, error)
	edit    func() (restore func() error, err error)
	unedit  func() (bool, error)
	log     io.Writer
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "mutants" {
		return runMutants(args[1:], stdout, stderr)
	}
	flags := flag.NewFlagSet("sw-dev-loop", flag.ContinueOnError)
	flags.SetOutput(stderr)
	commit := flags.String("commit", "HEAD", "The commit measured: the commit share's window ends at its commit time")
	reviews := flags.String("reviews", defaultReviews, "The file of fix-commit classifications")
	smoke := flags.Bool("smoke", true, "Time smoke with no change and with one line changed in a family crate")
	runs := flags.Int("runs", 3, "How many times to time smoke; each time is judged on its best run")
	lands := flags.String("lands", "", "The merge queue's lands.jsonl, for the parallel-work measure")
	var rustJUnit, goJSON files
	flags.Var(&rustJUnit, "rust-junit", "A nextest JUnit report of the whole workspace, for the suite times; repeat for several runs")
	flags.Var(&goJSON, "go-json", "A go test -json output of every package, for the suite times; repeat for several runs")
	thresholds := flags.String("thresholds", defaultThresholds, "The thresholds file: a suite with a threshold has a line however fast")
	history := flags.String("history", "", "The history of earlier runs: each test line shows its change since the newest earlier line")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 1 || *runs < 1 {
		fmt.Fprintln(stderr, "sw-dev-loop: name one scorecard file, and at least one run")
		return 2
	}
	g := func(args ...string) (string, error) { return gitOutput(ctx, args...) }
	root, err := g("rev-parse", "--show-toplevel")
	if err != nil {
		fmt.Fprintln(stderr, "sw-dev-loop:", err)
		return 2
	}
	root = strings.TrimSpace(root)
	suites, tracked, err := readSuites(rustJUnit, goJSON, *thresholds)
	if err != nil {
		fmt.Fprintln(stderr, "sw-dev-loop:", err)
		return 2
	}
	known, err := knownFailures(*thresholds)
	if err != nil {
		fmt.Fprintln(stderr, "sw-dev-loop:", err)
		return 1
	}
	d := deps{
		known: len(known), suites: suites, tracked: tracked,
		git: g, smoke: smokeRunner(ctx, root, stderr), log: stderr, lands: *lands,
		edit: appendLine(root, familyFile), unedit: removeLine(root, familyFile),
		read: func(name string) ([]byte, error) {
			return os.ReadFile(filepath.Join(root, filepath.FromSlash(name))) // #nosec G304 -- a file git ls-files lists.
		},
	}
	smokeRuns := 0
	if *smoke {
		smokeRuns = *runs
	}
	lines, err := measure(d, *commit, *reviews, smokeRuns)
	if err != nil {
		fmt.Fprintln(stderr, "sw-dev-loop:", err)
		return 1
	}
	var earlier []scorecard.Line
	if *history != "" {
		if earlier, err = scorecard.Read(*history); err != nil {
			fmt.Fprintf(stderr, "sw-dev-loop: the history, so no change is shown: %v\n", err)
		}
	}
	for i := range lines {
		lines[i] = scorecard.Stamp(lines[i])
		attempt := ""
		if lines[i].Attempt > 0 {
			attempt = fmt.Sprintf(", run %d", lines[i].Attempt)
		}
		fmt.Fprintf(stdout, "dev-loop  %s = %g %s (%s, n=%d%s)%s\n", lines[i].Key(), lines[i].Value, lines[i].Unit, lines[i].Stat, lines[i].N, attempt,
			changeSince(earlier, lines[i]))
	}
	if err := scorecard.Append(flags.Arg(0), lines...); err != nil {
		fmt.Fprintln(stderr, "sw-dev-loop:", err)
		return 1
	}
	return 0
}

// changeSince is how a test line moved since the newest line of its key in the history, the
// lines of earlier runs, or nothing for another line or a key the history lacks.
func changeSince(history []scorecard.Line, l scorecard.Line) string {
	if !strings.HasPrefix(l.Metric, "devloop.tests.") {
		return ""
	}
	for _, h := range slices.Backward(history) {
		if h.Key() == l.Key() {
			return fmt.Sprintf(", %+g since %g at %s on %s", l.Value-h.Value, h.Value, h.Commit, h.At.Format(time.DateOnly))
		}
	}
	return ""
}

// measure gives the lines of every measure at commit, with smokeRuns runs of the smoke times.
// The lines carry the commit's short hash and are not yet stamped with the host and time.
func measure(d deps, commit, reviewsPath string, smokeRuns int) ([]scorecard.Line, error) {
	out, err := d.git("rev-parse", "--short", commit+"^{commit}")
	if err != nil {
		return nil, err
	}
	short := strings.TrimSpace(out)
	r, err := newestReview(reviewsPath)
	if err != nil {
		return nil, err
	}
	at, err := time.Parse(time.DateOnly, r.Date)
	if err != nil {
		return nil, err
	}
	lines := []scorecard.Line{{Metric: metricCatchable, Value: float64(r.Catchable), Unit: "count", Stat: "value", N: r.FixCommits, At: at}}

	share, err := commitShare(d, commit, short)
	if err != nil {
		return nil, err
	}
	lines = append(lines, share)

	if smokeRuns > 0 {
		timed, err := smokeTimes(d, commit, smokeRuns)
		if err != nil {
			return nil, err
		}
		lines = append(lines, timed...)
	}
	marks, err := markLines(d)
	if err != nil {
		return nil, err
	}
	lines = append(lines, marks...)
	polls, err := pollLines(d)
	if err != nil {
		return nil, err
	}
	lines = append(lines, polls...)
	lines = append(lines, scorecard.Line{Metric: scorecard.MetricKnownFailures, Value: float64(d.known), Unit: "count", Stat: "value", N: 1})
	tested, err := testLines(d)
	if err != nil {
		return nil, err
	}
	lines = append(lines, tested...)
	suites, err := suiteLines(d.suites, d.tracked, d.log)
	if err != nil {
		return nil, err
	}
	lines = append(lines, suites...)
	parallel, err := parallelWork(d, commit, short)
	if err != nil {
		return nil, err
	}
	lines = append(lines, parallel...)
	for i := range lines {
		lines[i].Run = scorecard.RunDevLoop
		lines[i].Commit = short
	}
	return lines, nil
}

// knownFailures reads the known-failures list beside the thresholds file, each finding held
// to its file in the repository's findings, and refuses an entry whose metric has no threshold.
func knownFailures(thresholds string) (scorecard.KnownFailures, error) {
	th, err := scorecard.LoadThresholds(thresholds)
	if err != nil {
		return nil, err
	}
	path := scorecard.KnownFailuresBeside(thresholds)
	known, err := scorecard.LoadKnownFailures(path, scorecard.FindingsFor(path))
	if err != nil {
		return nil, err
	}
	return known, known.Validate(th)
}

// commitShare is the line of the share of fix and test commits in the window that ends at
// commit. A shallow clone would count only the commits it holds, and an empty window has no
// share, so both are refused rather than recorded as a share a ratchet would take as a limit.
func commitShare(d deps, commit, short string) (scorecard.Line, error) {
	out, err := d.git("rev-parse", "--is-shallow-repository")
	if err != nil {
		return scorecard.Line{}, err
	}
	if strings.TrimSpace(out) != "false" {
		return scorecard.Line{}, errors.New("the repository is a shallow clone, so its history may miss commits of the window; fetch with --unshallow")
	}
	out, err = d.git("log", "-1", "--format=%ct", commit)
	if err != nil {
		return scorecard.Line{}, err
	}
	end, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil {
		return scorecard.Line{}, fmt.Errorf("the commit time of %s: %w", commit, err)
	}
	log, err := d.git("log", "--no-merges", "--format=%ct %s", commit)
	if err != nil {
		return scorecard.Line{}, err
	}
	repair, total, err := repairShare(log, time.Unix(end, 0))
	if err != nil {
		return scorecard.Line{}, err
	}
	if total == 0 {
		return scorecard.Line{}, fmt.Errorf("no commit in the 7 days to %s, so there is no share to record", short)
	}
	fmt.Fprintf(d.log, "sw-dev-loop: %d of %d commits in the 7 days to %s are fix or test commits\n", repair, total, short)
	share := math.Round(1000*float64(repair)/float64(total)) / 10
	return scorecard.Line{Metric: metricRepairShare, Value: share, Unit: "percent", Stat: "value", N: total}, nil
}

// parallelWork is the two lines of the merge queue's day to commit's time: the worktrees that
// landed a commit, never fewer than one, and the faults. With no records file they are the one
// stream that worked before the queue, with no fault.
func parallelWork(d deps, commit, short string) ([]scorecard.Line, error) {
	var m landqueue.Parallel
	if d.lands == "" {
		m.Agents = 1
	} else {
		records, err := landqueue.ReadRecords(d.lands, d.log)
		if err != nil {
			return nil, err
		}
		out, err := d.git("log", "-1", "--format=%ct", commit)
		if err != nil {
			return nil, err
		}
		secs, err := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
		if err != nil {
			return nil, fmt.Errorf("the commit time of %s: %w", commit, err)
		}
		m = landqueue.ParallelWork(records, time.Unix(secs, 0))
		fmt.Fprintf(d.log, "sw-dev-loop: %d worktrees landed %d times in the 24 hours to %s, with %d faults\n", m.Agents, m.Lands, short, m.Faults)
	}
	return []scorecard.Line{
		{Metric: metricParallel, Value: float64(m.Agents), Unit: "count", Stat: "value", N: max(1, m.Lands)},
		{Metric: metricFaults, Value: float64(m.Faults), Unit: "count", Stat: "value", N: max(1, m.Lands)},
	}, nil
}

// newestReview reads the reviews file and returns its newest review, after checking that its
// counts agree.
func newestReview(path string) (review, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- the repository's reviews file.
	if err != nil {
		return review{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var all []review
	if err := decoder.Decode(&all); err != nil {
		return review{}, fmt.Errorf("%s: %w", path, err)
	}
	if len(all) == 0 {
		return review{}, fmt.Errorf("%s: no review", path)
	}
	newest := slices.MaxFunc(all, func(a, b review) int { return strings.Compare(a.Date, b.Date) })
	sum := 0
	for _, n := range newest.Classes {
		sum += n
	}
	switch {
	case strings.TrimSpace(newest.Method) == "":
		return review{}, fmt.Errorf("%s: the review of %s states no method", path, newest.Date)
	case newest.Catchable > newest.FixCommits:
		return review{}, fmt.Errorf("%s: the review of %s counts %d catchable of %d fix commits", path, newest.Date, newest.Catchable, newest.FixCommits)
	case sum != newest.Catchable:
		return review{}, fmt.Errorf("%s: the classes of the review of %s add up to %d, not its %d catchable", path, newest.Date, sum, newest.Catchable)
	}
	return newest, nil
}

// repairPrefix is a conventional-commit subject of type fix or test.
var repairPrefix = regexp.MustCompile(`^(fix|test)(\([^)]*\))?!?:`)

// repairShare counts the fix and test commits, and all commits, among the lines of log, each
// a commit time in Unix seconds and a subject, whose time is in the window that ends at end.
func repairShare(log string, end time.Time) (repair, total int, err error) {
	start := end.Add(-shareWindow)
	for line := range strings.Lines(log) {
		line = strings.TrimRight(line, "\n")
		if line == "" {
			continue
		}
		stamp, subject, _ := strings.Cut(line, " ")
		secs, err := strconv.ParseInt(stamp, 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("git log line %q: %w", line, err)
		}
		at := time.Unix(secs, 0)
		if !at.After(start) || at.After(end) {
			continue
		}
		total++
		if repairPrefix.MatchString(subject) {
			repair++
		}
	}
	return repair, total, nil
}

// smokeTimes times smoke runs times over, each run twice on the clean working tree and then
// twice with one line added to a family crate, removing the line at the end of each run
// whatever happens. It first removes a line a killed run left behind.
func smokeTimes(d deps, commit string, runs int) (lines []scorecard.Line, err error) {
	head, err := d.git("rev-parse", "HEAD")
	if err != nil {
		return nil, err
	}
	want, err := d.git("rev-parse", commit+"^{commit}")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(head) != strings.TrimSpace(want) {
		return nil, fmt.Errorf("the smoke times measure the working tree, which is not %s; check it out or pass --smoke=false", commit)
	}
	left, err := d.unedit()
	if err != nil {
		return nil, fmt.Errorf("remove the timing line a killed run left in %s: %w", familyFile, err)
	}
	if left {
		fmt.Fprintf(d.log, "sw-dev-loop: removed the timing line a killed run left in %s\n", familyFile)
	}
	status, err := d.git("status", "--porcelain")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(status) != "" {
		return nil, errors.New("the smoke times need a clean working tree, and this one has changes; commit or set them aside, or pass --smoke=false")
	}
	for attempt := 1; attempt <= runs; attempt++ {
		timed, err := smokeRun(d, attempt)
		if err != nil {
			return nil, err
		}
		lines = append(lines, timed...)
	}
	return lines, nil
}

// smokeRun is one run of the smoke times, its lines numbered attempt.
func smokeRun(d deps, attempt int) (lines []scorecard.Line, err error) {
	timed := func(metric string) error {
		took, err := d.smoke()
		if err != nil {
			return fmt.Errorf("%s, run %d: %w", metric, attempt, err)
		}
		fmt.Fprintf(d.log, "sw-dev-loop: %s, run %d, took %s\n", metric, attempt, took.Round(100*time.Millisecond))
		lines = append(lines, scorecard.Line{Metric: metric, Value: float64(took.Milliseconds()), Unit: "ms", Stat: "value", N: 1, Attempt: attempt})
		return nil
	}
	for _, metric := range []string{metricSmokeNone, metricSmokeNoneRerun} {
		if err := timed(metric); err != nil {
			return nil, err
		}
	}
	restore, err := d.edit()
	if err != nil {
		return nil, fmt.Errorf("add the timing line to %s: %w", familyFile, err)
	}
	defer func() {
		if rerr := restore(); rerr != nil {
			lines, err = nil, errors.Join(err, fmt.Errorf("restore %s: %w", familyFile, rerr))
		}
	}()
	for _, metric := range []string{metricSmokeFamily, metricSmokeFamilyRe} {
		if err := timed(metric); err != nil {
			return nil, err
		}
	}
	return lines, nil
}

// appendLine returns an edit that appends timingEdit to the file name inside dir and a restore
// that writes the file's first contents and modification time back, so the next run's "no
// change" is no change to Cargo either: with a new mtime Cargo checked the crate and forged
// again, 0.4 to 0.6 s of every no_change after the first. The file is opened inside dir, so
// the name cannot reach elsewhere.
func appendLine(dir, name string) func() (func() error, error) {
	return func() (func() error, error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		info, err := root.Stat(name)
		if err != nil {
			return nil, errors.Join(err, root.Close())
		}
		before, err := root.ReadFile(name)
		if err != nil {
			return nil, errors.Join(err, root.Close())
		}
		if err := root.WriteFile(name, append(slices.Clone(before), timingEdit...), info.Mode().Perm()); err != nil {
			return nil, errors.Join(err, root.Close())
		}
		return func() error {
			err := root.WriteFile(name, before, info.Mode().Perm())
			if err == nil {
				err = root.Chtimes(name, time.Time{}, info.ModTime())
			}
			return errors.Join(err, root.Close())
		}, nil
	}
}

// removeLine returns a function that removes every copy of timingEdit from the file name inside
// dir and says whether there was one.
func removeLine(dir, name string) func() (bool, error) {
	return func() (bool, error) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return false, err
		}
		defer func() { _ = root.Close() }()
		info, err := root.Stat(name)
		if err != nil {
			return false, err
		}
		data, err := root.ReadFile(name)
		if err != nil {
			return false, err
		}
		kept := strings.ReplaceAll(string(data), timingEdit, "")
		if kept == string(data) {
			return false, nil
		}
		return true, root.WriteFile(name, []byte(kept), info.Mode().Perm())
	}
}
