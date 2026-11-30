package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/landqueue"
	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// end is a commit time the tests measure at: 16 November 2026, 23:00 UTC.
var end = time.Date(2026, 11, 16, 23, 0, 0, 0, time.UTC)

// repo is the state fakeGit answers from: the commit's history, the working tree's status,
// whether the clone is shallow, the commit HEAD names when it is not the measured one, and the
// tracked files git ls-files lists, NUL-separated.
type repo struct {
	log, status string
	shallow     bool
	head        string
	files       string
}

const measured = "b0e17b6c597d4383a8fdf08933d77d620af68e49"

// git answers the git calls measure makes.
func (r repo) git(args ...string) (string, error) {
	switch {
	case args[0] == "rev-parse" && args[1] == "--short":
		return measured[:8] + "\n", nil
	case args[0] == "rev-parse" && args[1] == "--is-shallow-repository":
		return strconv.FormatBool(r.shallow) + "\n", nil
	case args[0] == "rev-parse" && args[1] == "HEAD" && r.head != "":
		return r.head + "\n", nil
	case args[0] == "rev-parse":
		return measured + "\n", nil
	case args[0] == "log" && args[1] == "-1":
		return strconv.FormatInt(end.Unix(), 10) + "\n", nil
	case args[0] == "log":
		return r.log, nil
	case args[0] == "status":
		return r.status, nil
	case args[0] == "ls-files":
		return r.files, nil
	}
	return "", errors.New("unexpected git " + strings.Join(args, " "))
}

func commitLine(at time.Time, subject string) string {
	return strconv.FormatInt(at.Unix(), 10) + " " + subject + "\n"
}

// oneCommit is a history with one fix commit in the window.
var oneCommit = commitLine(end, "fix: a")

// noEdit is an unedit that finds no line left behind.
func noEdit() (bool, error) { return false, nil }

func writeReviews(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "reviews.json")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func baseline(t *testing.T) string {
	t.Helper()
	return writeReviews(t, `[{"date": "2026-11-16", "method": "m", "window_days": 30, "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}]`)
}

// The share counts fix and test subjects, with or without a scope or a breaking mark, among
// the commits of the 7 days that end at the commit, and no commit outside them.
func TestRepairShareCountsFixAndTestCommitsInTheWindow(t *testing.T) {
	t.Parallel()
	log := commitLine(end.Add(time.Hour), "fix: after the commit") +
		commitLine(end, "fix(stack): at the commit") +
		commitLine(end.Add(-time.Hour), "test: a test") +
		commitLine(end.Add(-2*time.Hour), "feat!: a feature") +
		commitLine(end.Add(-3*time.Hour), "docs(dev-loop): a fix: in the subject") +
		commitLine(end.Add(-4*time.Hour), "fixup: not a fix") +
		commitLine(end.Add(-shareWindow+time.Second), "test(gates)!: the oldest in the window") +
		commitLine(end.Add(-shareWindow), "fix: on the window's start, outside it")
	repair, total, err := repairShare(log, end)
	if err != nil || repair != 3 || total != 6 {
		t.Fatalf("repair %d, total %d, %v; want 3 of 6", repair, total, err)
	}
	if _, _, err := repairShare("yesterday fix: x\n", end); err == nil {
		t.Fatal("a line without a commit time was read")
	}
}

// A window with no commit, which would record a share of 0 that a ratchet takes as the new
// limit, and a shallow clone, which may hold only part of the window, are both refused.
func TestTheShareRefusesAnEmptyWindowAndAShallowClone(t *testing.T) {
	t.Parallel()
	reviews := baseline(t)
	outside := commitLine(end.Add(-8*24*time.Hour), "fix: last week")
	for name, r := range map[string]repo{
		"empty window": {log: outside},
		"no history":   {},
		"shallow":      {log: oneCommit, shallow: true},
	} {
		lines, err := measure(deps{git: r.git, log: io.Discard}, "HEAD", reviews, 0)
		if err == nil || lines != nil {
			t.Errorf("%s: %d lines, %v", name, len(lines), err)
		}
	}
	if _, err := measure(deps{git: repo{log: oneCommit}.git, log: io.Discard}, "HEAD", reviews, 0); err != nil {
		t.Fatal(err)
	}
}

// The newest review by date is read whatever its place in the file, and a review whose
// classes do not add up to its catchable count, or that states no method, is refused.
func TestNewestReviewIsTheLatestDateAndItsCountsMustAgree(t *testing.T) {
	t.Parallel()
	path := writeReviews(t, `[
		{"date": "2026-11-30", "method": "m", "window_days": 30, "fix_commits": 300, "catchable": 40, "classes": {"a": 30, "b": 10}},
		{"date": "2026-11-16", "method": "m", "window_days": 30, "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}
	]`)
	r, err := newestReview(path)
	if err != nil || r.Date != "2026-11-30" || r.Catchable != 40 {
		t.Fatalf("%+v %v", r, err)
	}
	for name, text := range map[string]string{
		"classes":   `[{"date": "2026-11-16", "method": "m", "fix_commits": 441, "catchable": 95, "classes": {"a": 94}}]`,
		"method":    `[{"date": "2026-11-16", "method": " ", "fix_commits": 441, "catchable": 95, "classes": {"a": 95}}]`,
		"too many":  `[{"date": "2026-11-16", "method": "m", "fix_commits": 9, "catchable": 10, "classes": {"a": 10}}]`,
		"empty":     `[]`,
		"unknown":   `[{"date": "2026-11-16", "method": "m", "fix_commits": 441, "catchable": 0, "classes": {}, "extra": 1}]`,
		"malformed": `{`,
	} {
		if _, err := newestReview(writeReviews(t, text)); err == nil {
			t.Errorf("%s: the review was accepted", name)
		}
	}
}

// The committed reviews file reads, and its newest review is the plan's baseline or later.
func TestTheRepositoryReviewsRead(t *testing.T) {
	t.Parallel()
	r, err := newestReview("../../../" + defaultReviews)
	if err != nil || r.Date < "2026-11-16" {
		t.Fatalf("%+v %v", r, err)
	}
}

// A measurement writes every measure's line under the dev-loop run kind with the commit, and
// each run of the smoke times in order, numbered, with the family line added only for the
// last two of each run and removed before the next.
func TestMeasureWritesEveryLineAndUndoesTheEditEachRun(t *testing.T) {
	t.Parallel()
	log := commitLine(end, "fix: a") + commitLine(end.Add(-time.Hour), "docs: b") + commitLine(end.Add(-2*time.Hour), "feat: c")
	took := time.Duration(0)
	edited := false
	var seen []string
	d := deps{
		git: repo{log: log}.git,
		smoke: func() (time.Duration, error) {
			seen = append(seen, map[bool]string{false: "clean", true: "edited"}[edited])
			took += time.Second
			return took, nil
		},
		edit: func() (func() error, error) {
			edited = true
			return func() error { edited = false; return nil }, nil
		},
		unedit: noEdit,
		log:    io.Discard,
	}
	lines, err := measure(d, "HEAD", baseline(t), 2)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(seen, " "); got != "clean clean edited edited clean clean edited edited" || edited {
		t.Errorf("the runs saw %s; edited at the end: %v", got, edited)
	}
	var got []string
	for _, l := range lines {
		if l.Run != scorecard.RunDevLoop || l.Commit != "b0e17b6c" {
			t.Errorf("%+v", l)
		}
		got = append(got, l.Metric+"="+strconv.FormatFloat(l.Value, 'g', -1, 64)+"#"+strconv.Itoa(l.Attempt))
	}
	want := []string{
		metricCatchable + "=95#0", metricRepairShare + "=33.3#0",
		metricSmokeNone + "=1000#1", metricSmokeNoneRerun + "=2000#1", metricSmokeFamily + "=3000#1", metricSmokeFamilyRe + "=4000#1",
		metricSmokeNone + "=5000#2", metricSmokeNoneRerun + "=6000#2", metricSmokeFamily + "=7000#2", metricSmokeFamilyRe + "=8000#2",
	}
	for _, metric := range slices.Concat(markMetrics, exemptMetrics, boundMetrics, pollMetrics) {
		want = append(want, metric+"=0#0")
	}
	want = append(want, scorecard.MetricKnownFailures+"=0#0")
	for _, metric := range testMetrics {
		want = append(want, metric+"=0#0")
	}
	want = append(want, metricParallel+"=1#0", metricFaults+"=0#0")
	if !slices.Equal(got, want) {
		t.Errorf("lines\n%v\nwant\n%v", got, want)
	}
}

// The smoke times refuse a working tree with changes and a HEAD that is not the measured
// commit, before any smoke runs. Without them only the other four lines and the mark counts
// are written.
func TestSmokeTimesRefuseADirtyTreeAndAnotherHead(t *testing.T) {
	t.Parallel()
	reviews := baseline(t)
	never := func() (time.Duration, error) { t.Error("smoke ran"); return 0, nil }
	for name, r := range map[string]repo{
		"a dirty tree": {log: oneCommit, status: " M cli/Makefile\n"},
		"another HEAD": {log: oneCommit, head: "649c0498" + strings.Repeat("0", 32)},
	} {
		d := deps{git: r.git, smoke: never, unedit: noEdit, log: io.Discard}
		if lines, err := measure(d, "b0e17b6c", reviews, 3); err == nil || lines != nil {
			t.Errorf("%s: %d lines, %v", name, len(lines), err)
		}
		if lines, err := measure(d, "b0e17b6c", reviews, 0); err != nil || len(lines) != 5+len(markMetrics)+len(exemptMetrics)+len(boundMetrics)+len(pollMetrics)+len(testMetrics) {
			t.Errorf("%s without smoke: %v %d lines", name, err, len(lines))
		}
	}
}

// A smoke that fails while the line is added, an edit that cannot be made and a restore that
// fails each end the measurement with no line, and the line is undone whenever it was made.
func TestSmokeTimesFailWithNoLineAndAlwaysUndoTheEdit(t *testing.T) {
	t.Parallel()
	reviews := baseline(t)
	cases := map[string]struct {
		failSmoke, failEdit, failRestore bool
	}{
		"smoke fails":   {failSmoke: true},
		"edit fails":    {failEdit: true},
		"restore fails": {failRestore: true},
	}
	for name, c := range cases {
		runs, edited := 0, false
		d := deps{
			git: repo{log: oneCommit}.git,
			smoke: func() (time.Duration, error) {
				runs++
				if c.failSmoke && edited {
					return 0, errors.New("clippy failed")
				}
				return time.Second, nil
			},
			edit: func() (func() error, error) {
				if c.failEdit {
					return nil, errors.New("read-only")
				}
				edited = true
				return func() error {
					if c.failRestore {
						return errors.New("disk full")
					}
					edited = false
					return nil
				}, nil
			},
			unedit: noEdit,
			log:    io.Discard,
		}
		lines, err := measure(d, "HEAD", reviews, 3)
		if err == nil || lines != nil {
			t.Errorf("%s: %d lines, %v", name, len(lines), err)
		}
		if edited != c.failRestore {
			t.Errorf("%s: the line is still added: %v", name, edited)
		}
		if c.failEdit && runs != 2 {
			t.Errorf("%s: %d smoke runs after the edit failed", name, runs)
		}
	}
}

// The edit appends the line and the restore writes back the file's first contents and mtime;
// a line a killed run left behind is removed before the next measurement, and the smoke times
// say so.
func TestAppendLineEditsAndRestoresAndALeftLineIsRemoved(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.rs")
	if err := os.WriteFile(path, []byte("fn main() {}\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	was := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, was, was); err != nil {
		t.Fatal(err)
	}
	restore, err := appendLine(dir, "lib.rs")()
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "fn main() {}\n"+timingEdit {
		t.Fatalf("edited: %q", data)
	}
	if err := restore(); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "fn main() {}\n" {
		t.Fatalf("restored: %q", data)
	}
	// The mtime comes back with the bytes, or Cargo checks the crate again in the next
	// no_change run (the 0.4 to 0.6 s every attempt after the first paid).
	if info, err := os.Stat(path); err != nil || !info.ModTime().Equal(was) {
		t.Fatalf("restored mtime: %v %v, want %v", info.ModTime(), err, was)
	}
	if _, err := appendLine(dir, "lib.rs")(); err != nil {
		t.Fatal(err)
	}
	unedit := removeLine(dir, "lib.rs")
	if left, err := unedit(); err != nil || !left {
		t.Fatalf("the left line: %v %v", left, err)
	}
	if data, _ := os.ReadFile(path); string(data) != "fn main() {}\n" {
		t.Fatalf("after removing the left line: %q", data)
	}
	if left, err := unedit(); err != nil || left {
		t.Fatalf("a clean file: %v %v", left, err)
	}
	if _, err := appendLine(dir, "missing.rs")(); err == nil {
		t.Fatal("a missing file was edited")
	}
	var note strings.Builder
	d := deps{
		git: repo{log: oneCommit}.git, smoke: func() (time.Duration, error) { return time.Second, nil },
		edit:   func() (func() error, error) { return func() error { return nil }, nil },
		unedit: func() (bool, error) { return true, nil }, log: &note,
	}
	if _, err := measure(d, "HEAD", baseline(t), 1); err != nil || !strings.Contains(note.String(), "removed the timing line a killed run left") {
		t.Fatalf("%v\n%s", err, note.String())
	}
}

// Every dev-loop threshold has a line the command writes, and every line but a debt mark count
// has a threshold, whose reason cites the plan: each lane of phase 2 adds the limits of its
// own mark counts when it lands, and each exemption count has its own from the start. A suite
// time is written for whichever suites the reports hold, so its threshold needs only its form. A value just past each limit's noise band fails the check,
// so a threshold set the wrong way round, or with no limit, does not pass.
func TestTheRepositoryThresholdsCoverEveryLineAndFailAWorseValue(t *testing.T) {
	t.Parallel()
	th, err := scorecard.LoadThresholds("../../testdata/scorecard/thresholds.json")
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for key := range th {
		if strings.HasSuffix(key, "@"+scorecard.RunDevLoop) {
			keys = append(keys, strings.TrimSuffix(key, "@"+scorecard.RunDevLoop))
		}
	}
	written := slices.Concat(metrics, markMetrics, exemptMetrics, boundMetrics, pollMetrics, testMetrics)
	suite := func(key string) bool {
		return (strings.HasPrefix(key, suitePrefix+"rust.") || strings.HasPrefix(key, suitePrefix+"go.")) && strings.HasSuffix(key, suiteSuffix)
	}
	for _, key := range keys {
		if !slices.Contains(written, key) && !suite(key) {
			t.Errorf("the dev-loop threshold %s is no metric the command writes", key)
		}
	}
	for _, metric := range slices.Concat(metrics, exemptMetrics, boundMetrics, pollMetrics) {
		if !slices.Contains(keys, metric) {
			t.Errorf("the metric %s has no dev-loop threshold", metric)
		}
	}
	for _, metric := range keys {
		limit := th[metric+"@"+scorecard.RunDevLoop]
		if !strings.Contains(limit.Reason, "development-loop-plan.md") {
			t.Errorf("%s gives no reason that cites the plan", metric)
		}
		worse := limit.Limit*(1+limit.Noise) + 1
		if limit.Better == scorecard.Higher {
			worse = limit.Limit*(1-limit.Noise) - 1
		}
		l := scorecard.Line{Metric: metric, Run: scorecard.RunDevLoop, Value: worse, Unit: limit.Unit, Stat: "value", N: 1}
		if v := scorecard.Check(th, []scorecard.Line{l}, "linux")[0]; v.Status != scorecard.Fail {
			t.Errorf("%s = %g passed: %+v", metric, worse, v)
		}
	}
}

// The parallel-work lines count the worktrees that landed a commit in the 24 hours to the
// commit, never fewer than one, and the faults of that day; with no file, one stream and no
// fault.
func TestParallelWorkReadsTheLands(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	lands := filepath.Join(dir, "lands.jsonl")
	text := ""
	one := []string{"c1"}
	for _, r := range []landqueue.Record{
		{At: end.Add(-time.Hour), Worktree: "a", Result: landqueue.Landed, Commits: one},
		{At: end.Add(-2 * time.Hour), Worktree: "b", Result: landqueue.Landed, Commits: one, LockWaitMS: 30000},
		{At: end.Add(-3 * time.Hour), Worktree: "c", Result: landqueue.Landed, Commits: []string{}},
		{At: end.Add(-4 * time.Hour), Worktree: "d", Result: landqueue.Landed, Commits: one, LockWaitMS: 90000},
		{At: end.Add(-5 * time.Hour), Worktree: "c", Result: landqueue.ChangedDuringCheck},
		{At: end.Add(-30 * time.Hour), Worktree: "e", Result: landqueue.Landed, Commits: one},
	} {
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		text += string(line) + "\n"
	}
	if err := os.WriteFile(lands, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "old.jsonl")
	if err := os.WriteFile(old, []byte(text[strings.LastIndex(strings.TrimSpace(text), "\n")+1:]), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path           string
		agents, faults float64
		n              int
	}{
		{lands, 3, 2, 3},
		{"", 1, 0, 1},
		{old, 1, 0, 1},
	} {
		lines, err := measure(deps{git: repo{log: oneCommit}.git, log: io.Discard, lands: c.path}, "HEAD", baseline(t), 0)
		if err != nil {
			t.Fatal(err)
		}
		agents, faults := lines[len(lines)-2], lines[len(lines)-1]
		if agents.Metric != metricParallel || agents.Value != c.agents || agents.N != c.n ||
			faults.Metric != metricFaults || faults.Value != c.faults {
			t.Errorf("lands %q: %+v and %+v, want %g agents of n=%d and %g faults", c.path, agents, faults, c.agents, c.n, c.faults)
		}
	}
}

// fixtures reads a file of testdata/marks by the name it stands for: lib.rs is
// lib.rs.fixture, so the repository's own counts never read the fixtures.
func fixtures(name string) ([]byte, error) {
	return os.ReadFile(filepath.Join("testdata", "marks", filepath.Base(name)+".fixture"))
}

// The counts read each mark form in its own language, count debt apart from a home or an ok,
// write a line for every known class of each, zero included, and skip a tracked file the
// working tree has deleted.
func TestMarkCountsCountEachClassOfEachForm(t *testing.T) {
	t.Parallel()
	d := deps{git: repo{files: "core/lib.rs\x00cli/run.go\x00core/gone.rs\x00docs/x.md\x00app/Store.swift\x00"}.git, read: fixtures, log: io.Discard}
	lines, err := markLines(d)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]float64{
		"devloop.marked.rust.time": 2, "devloop.marked.rust.spawn": 1, "devloop.marked.rust.index": 1, "devloop.marked.rust_test.time": 1,
		"devloop.marked.go.time": 1, "devloop.marked.go.files": 1, "devloop.marked.names": 2,
		"devloop.exempt.rust.files": 1, "devloop.exempt.rust.index": 1, "devloop.exempt.rust_test.time": 1,
		"devloop.exempt.go.process": 1, "devloop.exempt.names": 2,
		"devloop.marked.invariant": 1, "devloop.exempt.invariant": 2, "devloop.marked.flag": 1, "devloop.exempt.flag": 1,
		"devloop.marked.rust_test.timeout": 1, "devloop.exempt.rust_test.timeout": 1, "devloop.bound.rust_test.timeout": 2,
	}
	var got []string
	for _, l := range lines {
		got = append(got, l.Metric)
		// The names lines count the marks of all three languages, so their n is the files of all three.
		n := 1
		if strings.HasSuffix(l.Metric, ".names") {
			n = 3
		}
		if l.Value != want[l.Metric] || l.Unit != "count" || l.N != n {
			t.Errorf("%s = %g %s, n=%d; want %g count, n=%d", l.Metric, l.Value, l.Unit, l.N, want[l.Metric], n)
		}
	}
	if all := slices.Concat(markMetrics, exemptMetrics, boundMetrics); !slices.Equal(got, all) || len(got) != 33 {
		t.Errorf("the lines %v are not the %d mark metrics", got, len(all))
	}
}

// A mark that names a class its form does not know fails the count, naming the file and line.
func TestAMarkOfAnUnknownClassIsAnError(t *testing.T) {
	t.Parallel()
	d := deps{git: repo{files: "core/unknown.rs\x00"}.git, read: fixtures, log: io.Discard}
	_, err := markLines(d)
	if err == nil || !strings.Contains(err.Error(), `core/unknown.rs:3: the mark names the class "sleep"`) {
		t.Fatalf("an unknown class: %v", err)
	}
}

// A bound is a timeout rule's form only, and a timeout rule's mark names the class timeout:
// either mistake fails the count, naming the file and line.
func TestABoundOutsideATimeoutRuleAndATimeoutMarkOfAnotherClassAreErrors(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"core/bound.rs":     `core/bound.rs:4: the mark is bound(time), and only a timeout rule's mark may be a bound`,
		"core/timeclass.rs": `core/timeclass.rs:4: the mark names the class "time", which is not one of timeout`,
	} {
		d := deps{git: repo{files: name + "\x00"}.git, read: fixtures, log: io.Discard}
		if _, err := markLines(d); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %s", name, err, want)
		}
	}
}

// measure writes the mark counts beside the other lines, before the parallel-work lines.
func TestMeasureWritesTheMarkCounts(t *testing.T) {
	t.Parallel()
	lines, err := measure(deps{git: repo{log: oneCommit, files: "core/lib.rs\x00"}.git, read: fixtures, log: io.Discard}, "HEAD", baseline(t), 0)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(lines, func(l scorecard.Line) bool { return l.Metric == "devloop.marked.rust.time" })
	if i < 0 || lines[i].Value != 2 || lines[i].Run != scorecard.RunDevLoop || lines[i].Commit != measured[:8] {
		t.Fatalf("the rust time count: %+v", lines)
	}
}

// Each place a linter honours no mark is not counted, one form at a time, so a counter that
// reads one of them again fails here by name. The texts spell "(" as \x28, so an rg for the
// plan's mark patterns over the repository does not find them.
func TestTextWhereNoLinterHonoursAMarkIsNotCounted(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ name, file, text string }{
		{"a Go example in a comment", "x.go", "package p\n// //nolint:forbidigo // debt\x28time): x\n"},
		{"a Go block comment", "x.go", "package p\n/* //nolint:forbidigo // debt\x28time): x */\n"},
		{"a Go string", "x.go", "package p\nvar s = \"//nolint:forbidigo // debt\x28time): x\"\n"},
		{"a Go raw string", "x.go", "package p\nvar s = `//nolint:forbidigo // debt\x28time): x`\n"},
		{"a Rust doc comment", "x.rs", "/// #[expect(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n"},
		{"a Rust inner doc comment", "x.rs", "//! reason = \"debt\x28time): x\"\n"},
		{"a Rust block comment", "x.rs", "/* #[expect(clippy::x, reason = \"debt\x28time): x\")] */\n"},
		{"a Rust string", "x.rs", "const S: &str = \"#[expect(clippy::x, reason = \\\"debt\x28time): x\\\")]\";\n"},
		{"a Rust raw string", "x.rs", "const S: &str = r#\"#[expect(clippy::x, reason = \"debt\x28time): x\")]\"#;\n"},
		{"a Rust allow", "x.rs", "#[allow(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n"},
		{"a doc-comment suppression", "x.rs", "/// ast-grep-ignore: r -- debt\x28time): x\nfn f() {}\n"},
		{"a suppression in a string", "x.rs", "const S: &str = \"// ast-grep-ignore: r -- debt\x28time): x\";\n"},
		{"a block-comment suppression", "x.rs", "/* ast-grep-ignore: r -- debt\x28time): x */\n"},
		{"a Go suppression in a string", "x.go", "package p\nvar s = \"// ast-grep-ignore: no-capability-literal-go -- debt\x28names): x\"\n"},
		{"a Go block-comment suppression", "x.go", "package p\n/* ast-grep-ignore: no-capability-literal-go -- debt\x28names): x */\n"},
		{"a Go suppression of another rule", "x.go", "package p\n// ast-grep-ignore: r -- debt\x28time): x\n"},
		{"a Swift doc comment", "x.swift", "/// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n"},
		{"a Swift nested block comment", "x.swift", "/* /* */ // ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x */\n"},
		{"a Swift string", "x.swift", "let s = \"// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"\n"},
		{"a Swift raw string", "x.swift", "let s = #\"\"// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"#\n"},
		{"a Swift multi-line string", "x.swift", "let s = \"\"\"\n// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n\"\"\"\n"},
		{"a Swift interpolation's string", "x.swift", "let s = \"\\(f(\")\"))// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\"\n"},
	} {
		counts := map[string]int{}
		if err := markCounts(c.file, []byte(c.text), counts); err != nil || len(counts) != 0 {
			t.Errorf("%s: counted %v, %v", c.name, counts, err)
		}
	}
	// And the real forms, for contrast.
	for file, text := range map[string]string{
		"x.go":    "package p\nfunc f() {\n\tg() //nolint:forbidigo // debt\x28time): x\n}\n",
		"y.rs":    "#[expect(clippy::x, reason = \"debt\x28time): x\")]\nfn f() {}\n",
		"z.rs":    "fn f() {\n    // ast-grep-ignore: r -- debt\x28time): x\n}\n",
		"n.rs":    "fn f() {\n    // ast-grep-ignore: no-capability-literal-rust -- home\x28names): x\n}\n",
		"n.go":    "package p\n// ast-grep-ignore: no-capability-literal-go -- home\x28names): x\n",
		"n.swift": "let s = \"x\" // a comment\n// ast-grep-ignore: no-capability-literal-swift -- debt\x28names): x\n",
		"i.rs":    "fn f() {\n    debug_assert!(x); // ast-grep-ignore: no-debug-assert-outside-invariant -- ok\x28invariant): x\n}\n",
		"f.rs":    "struct S {\n    a: bool, // ast-grep-ignore: no-new-state-flag -- debt\x28flag): x\n}\n",
	} {
		counts := map[string]int{}
		if err := markCounts(file, []byte(text), counts); err != nil || len(counts) != 1 {
			t.Errorf("%s: counted %v, %v", file, counts, err)
		}
	}
}

// The command's own files hold no mark: its comments and tests show the forms without being
// counted.
func TestTheCountersOwnFilesCountNoMark(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"marks.go", "main.go", "polls.go", "suites.go", "main_test.go", "suites_test.go", "testlines.go", "testlines_test.go"} {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		counts := map[string]int{}
		if err := markCounts(name, text, counts); err != nil || len(counts) != 0 {
			t.Errorf("%s: counted %v, %v", name, counts, err)
		}
	}
}
