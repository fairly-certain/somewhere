package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/scorecard"
)

// check --commit fails, naming each, on the lines another commit measured: on 8 November a
// local scorecard file still held quality.sweep.boundaries@quick = 45 from an old run, and
// eval-quick's lines were checked beside it. A short hash names its commit whatever its
// length, and without --commit no line is stale.
func TestCheckFailsOnLinesAnotherCommitMeasured(t *testing.T) {
	dir := t.TempDir()
	thresholds := filepath.Join(dir, "thresholds.json")
	if err := scorecard.WriteThresholds(thresholds, scorecard.Thresholds{
		"eval.correct@eval-scripted":     {Limit: 1, Unit: "ratio", Better: scorecard.Higher},
		"quality.sweep.boundaries@quick": {Limit: 40, Unit: "count", Better: scorecard.Higher},
	}); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 8, 1, 0, 0, 0, time.UTC)
	write := func(lines ...scorecard.Line) string {
		t.Helper()
		var b bytes.Buffer
		for _, l := range lines {
			if err := json.NewEncoder(&b).Encode(l); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(t.TempDir(), "scorecard.jsonl")
		if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	current := scorecard.Line{Metric: "eval.correct", Run: "eval-scripted", Value: 1, Unit: "ratio", Stat: "mean", N: 40, Commit: "7b95a26d", At: at}
	old := scorecard.Line{Metric: "quality.sweep.boundaries", Run: "quick", Value: 45, Unit: "count", Stat: "value", N: 15, At: at.Add(-24 * time.Hour)}
	check := func(commit, file string) (int, string) {
		var out bytes.Buffer
		args := []string{"check", "--thresholds", thresholds}
		if commit != "" {
			args = append(args, "--commit", commit)
		}
		return run(append(args, file), &out, &out), out.String()
	}
	stale := write(current, old)
	if code, out := check("7b95a26d", stale); code != 1 || !strings.Contains(out, "stale     quality.sweep.boundaries@quick = 45") ||
		!strings.Contains(out, "1 line(s) this commit did not measure") || strings.Contains(out, "eval.correct@eval-scripted = 1 ratio, measured") {
		t.Errorf("a file with an old line: exit %d\n%s", code, out)
	}
	if code, out := check("", stale); code != 0 {
		t.Errorf("without --commit: exit %d\n%s", code, out)
	}
	fresh := write(current, scorecard.Line{Metric: "quality.sweep.boundaries", Run: "quick", Value: 551, Unit: "count", Stat: "value", N: 15, Commit: "7b95a26d1", At: at})
	if code, out := check("7b95a26d", fresh); code != 0 || strings.Contains(out, "stale") {
		t.Errorf("a file this commit wrote: exit %d\n%s", code, out)
	}
	complete := func(kind, file string) (int, string) {
		var out bytes.Buffer
		return run([]string{"check", "--thresholds", thresholds, "--complete", kind, file}, &out, &out), out.String()
	}
	// --complete fails on a threshold of its kind the run wrote no line for, and only its kind.
	if code, out := complete("quick", write(current)); code != 1 || !strings.Contains(out, "missing   quality.sweep.boundaries@quick") {
		t.Errorf("--complete quick without the quick line: exit %d\n%s", code, out)
	}
	if code, out := complete("quick", fresh); code != 0 || strings.Contains(out, "missing") {
		t.Errorf("--complete quick with every quick line: exit %d\n%s", code, out)
	}
	if code, out := complete("eval-scripted", write(old)); code != 1 || !strings.Contains(out, "missing   eval.correct@eval-scripted") || strings.Contains(out, "missing   quality") {
		t.Errorf("--complete eval-scripted: exit %d\n%s", code, out)
	}
}

// The Mac's quick transport lines of F165, measured at 5c237786 since the writer sets
// fullfsync (F79): with the Mac otherwise idle, and the six that failed in a run while it
// was busy.
var (
	macIdle = map[string]float64{
		"p7.transport.intent_acceptance":          12.957,
		"p7.transport.accepted_visible":           17.245,
		"p7.transport.settled_visible":            25.906,
		"p7.transport.s8_intent_acceptance":       32.702,
		"p7.transport.s8_machines_view":           23.807,
		"p7.transport.write_beside_hung_instance": 21.34,
		"p7.transport.relayed_visible":            77.192,
	}
	macBusy = map[string]float64{
		"p7.transport.accepted_visible":           18.185,
		"p7.transport.settled_visible":            24.893,
		"p7.transport.s8_intent_acceptance":       37.588,
		"p7.transport.s8_machines_view":           32.792,
		"p7.transport.write_beside_hung_instance": 23.168,
		"p7.transport.relayed_visible":            84.49,
	}
)

// The repository's thresholds hold the Mac's measured lines to the Mac's own limits, and they
// pass, each line naming the limit and its finding. The same lines on Linux are held to
// Linux's limits, its own on disk for three (F173), and six fail, as they did on the Mac
// before F165. A line's own OS decides over --host, which names the host of lines that record none.
func TestTheMacsMeasuredLinesPassOnTheMacAndFailOnLinux(t *testing.T) {
	const thresholds = "../../testdata/scorecard/thresholds.json"
	write := func(values map[string]float64, goos string) string {
		t.Helper()
		var b bytes.Buffer
		at := time.Date(2026, 11, 11, 3, 0, 0, 0, time.UTC)
		for metric, value := range values {
			l := scorecard.Line{Metric: metric, Run: scorecard.RunQuick, Value: value, Unit: "ms", Stat: "p95", N: 50, Commit: "5c237786", OS: goos, At: at}
			if err := json.NewEncoder(&b).Encode(l); err != nil {
				t.Fatal(err)
			}
		}
		path := filepath.Join(t.TempDir(), "scorecard.jsonl")
		if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(host, file string) (int, string) {
		var out bytes.Buffer
		return run([]string{"check", "--thresholds", thresholds, "--host", host, "--commit", "5c237786", file}, &out, &out), out.String()
	}
	for name, values := range map[string]map[string]float64{"idle": macIdle, "busy": macBusy} {
		code, out := check("darwin", write(values, ""))
		if code != 0 || strings.Count(out, "darwin's own limit (F165)") != len(values) || strings.Contains(out, "fail") {
			t.Errorf("the Mac's %s run on the Mac: exit %d\n%s", name, code, out)
		}
		if code, out := check("linux", write(values, "darwin")); code != 0 || strings.Contains(out, "fail") {
			t.Errorf("the Mac's %s run, recorded as darwin, checked on Linux: exit %d\n%s", name, code, out)
		}
	}
	code, out := check("linux", write(macIdle, ""))
	if code != 1 || !strings.Contains(out, "6 metric(s) regressed") || strings.Count(out, "linux's own limit (F173)") != 3 || strings.Contains(out, "darwin's own") ||
		!strings.Contains(out, "pass      p7.transport.intent_acceptance@quick = 12.957 ms against at most 10 within 50%, the shared limit (darwin has its own)") {
		t.Errorf("the Mac's idle run on Linux: exit %d\n%s", code, out)
	}
	for metric := range macBusy {
		if !strings.Contains(out, "fail      "+metric+"@quick") {
			t.Errorf("%s passed on Linux:\n%s", metric, out)
		}
	}
	if code, out := check("darwin", write(macIdle, "linux")); code != 1 || !strings.Contains(out, "6 metric(s) regressed") {
		t.Errorf("the lines recorded as linux, checked on the Mac: exit %d\n%s", code, out)
	}
}

// ratchet moves a host's own limit only from that host's lines, and says whose it moved.
func TestRatchetSaysWhoseLimitItMoved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "thresholds.json")
	if err := scorecard.WriteThresholds(path, scorecard.Thresholds{"p7.a@quick": {Limit: 10, Unit: "ms", Better: scorecard.Lower, Noise: 0.5, Target: 250,
		Hosts: map[string]scorecard.HostLimit{"darwin": {Limit: 40, Noise: 0.5, Reason: "fullfsync", Finding: "F165"}}}}); err != nil {
		t.Fatal(err)
	}
	lines := filepath.Join(t.TempDir(), "scorecard.jsonl")
	if err := scorecard.Append(lines, scorecard.Line{Metric: "p7.a", Run: "quick", Value: 16, Unit: "ms", Stat: "p95", N: 1, OS: "darwin"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"ratchet", "--thresholds", path, "--host", "linux", lines}, &out, &out); code != 0 ||
		out.String() != "p7.a@quick, darwin's own limit: 40 -> 24\n" {
		t.Fatalf("exit %d\n%s", code, out.String())
	}
	th, err := scorecard.LoadThresholds(path)
	if err != nil || th["p7.a@quick"].Limit != 10 || th["p7.a@quick"].Hosts["darwin"].Limit != 24 {
		t.Fatalf("%v %+v", err, th)
	}
}

// retry exits 1, naming the line, while a quick latency misses its limit on its best run so
// far, and 0 once a run passes it; check then shows every run's value beside the best (F170).
func TestRetryAndCheckShowEveryRunOfTheQuickGate(t *testing.T) {
	thresholds := filepath.Join(t.TempDir(), "thresholds.json")
	if err := scorecard.WriteThresholds(thresholds, scorecard.Thresholds{"p7.a@quick": {Limit: 10, Unit: "ms", Better: scorecard.Lower, Noise: 0.5}}); err != nil {
		t.Fatal(err)
	}
	lines := filepath.Join(t.TempDir(), "scorecard.jsonl")
	call := func(args ...string) (int, string) {
		var out bytes.Buffer
		return run(append(args, "--thresholds", thresholds, lines), &out, &out), out.String()
	}
	for attempt, value := range []float64{30, 18} {
		if err := scorecard.Append(lines, scorecard.Line{Metric: "p7.a", Run: "quick", Value: value, Unit: "ms", Stat: "p95", N: 50, OS: "linux", Attempt: attempt + 1}); err != nil {
			t.Fatal(err)
		}
	}
	if code, out := call("retry"); code != 1 || !strings.Contains(out, "again     p7.a@quick = 18 ms against at most 10 within 50%, the best of 2 runs: 30, 18") {
		t.Errorf("retry after two missed runs: exit %d\n%s", code, out)
	}
	if err := scorecard.Append(lines, scorecard.Line{Metric: "p7.a", Run: "quick", Value: 12, Unit: "ms", Stat: "p95", N: 50, OS: "linux", Attempt: 3}); err != nil {
		t.Fatal(err)
	}
	if code, out := call("retry"); code != 0 || out != "" {
		t.Errorf("retry after a passing run: exit %d\n%s", code, out)
	}
	if code, out := call("check"); code != 0 || !strings.Contains(out, "pass      p7.a@quick = 12 ms against at most 10 within 50%, the best of 3 runs: 30, 18, 12") {
		t.Errorf("check: exit %d\n%s", code, out)
	}
	// A run on a RAM disk fails however fast, saying so, and is never measured again for it.
	if err := scorecard.Append(lines, scorecard.Line{Metric: "p7.a", Run: "quick", Value: 1, Unit: "ms", Stat: "p95", N: 50, OS: "linux", Stores: "tmpfs", Attempt: 4}); err != nil {
		t.Fatal(err)
	}
	if code, out := call("check"); code != 1 || !strings.Contains(out, "fail      p7.a@quick = 1 ms against at most 10 within 50%, the best of 4 runs: 30, 18, 12, 1: the stores were on tmpfs, a RAM disk, and the limit was taken on a disk") ||
		!strings.Contains(out, "1 latency line(s) were measured with the stores on a RAM disk") || strings.Contains(out, "regressed") {
		t.Errorf("check on a RAM disk: exit %d\n%s", code, out)
	}
	if code, out := call("retry"); code != 0 {
		t.Errorf("retry on a RAM disk: exit %d\n%s", code, out)
	}
}

// The nightly full run of 17 November 2026 (CI run 44065426651, its scorecard-full artefact,
// testdata/nightly-2026-11-17.jsonl) against the repository's thresholds. With F36 listed,
// its machines View read whole, 1,095 ms against 100, is recorded and printed as known and the
// check passes; with the entry removed, the same file fails as it did. Checked as a complete
// full run it still fails, on kernel.step.p99@full: the run stopped at the Go test's failure
// before the step loop's test wrote its line. A list whose finding is closed, or an entry for a
// metric that meets its limit, fails the check.
func TestCheckHoldsTheNightlyF36MissAsKnown(t *testing.T) {
	t.Parallel()
	const thresholds = "../../testdata/scorecard/thresholds.json"
	const nightly = "testdata/nightly-2026-11-17.jsonl"
	const entry = `{"id": "p7.core.view.machines_every_row@full", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "read whole"}`
	dir := t.TempDir()
	findings := filepath.Join(dir, "findings")
	if err := os.Mkdir(findings, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(findings, "F36.md"), []byte("# F36\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	list := func(text string) string {
		path := filepath.Join(t.TempDir(), "known-failures.json")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	check := func(known, findings, file string, extra ...string) (int, string) {
		var out bytes.Buffer
		args := append([]string{"check", "--thresholds", thresholds, "--known", known, "--findings", findings, "--host", "linux", "--commit", "7831f28a57"}, extra...)
		return run(append(args, file), &out, &out), out.String()
	}
	held := list("[" + entry + "]")
	if code, out := check(held, findings, nightly); code != 0 ||
		!strings.Contains(out, "known     F36: p7.core.view.machines_every_row@full = 1095.208 ms against at most 100 within 50%") ||
		!strings.Contains(out, "1 known failure(s) recorded and not failed") || strings.Contains(out, "regressed") {
		t.Errorf("with F36 listed: exit %d\n%s", code, out)
	}
	if code, out := check(list("[]"), findings, nightly); code != 1 ||
		!strings.Contains(out, "fail      p7.core.view.machines_every_row@full = 1095.208 ms") ||
		!strings.Contains(out, "1 metric(s) regressed past their limit") || strings.Contains(out, "known ") {
		t.Errorf("with the entry removed: exit %d\n%s", code, out)
	}
	if code, out := check(held, findings, nightly, "--complete", "full"); code != 1 ||
		!strings.Contains(out, "missing   kernel.step.p99@full") || !strings.Contains(out, "known     F36") {
		t.Errorf("as a complete full run: exit %d\n%s", code, out)
	}
	data, err := os.ReadFile(nightly)
	if err != nil {
		t.Fatal(err)
	}
	step := scorecard.Line{Metric: "kernel.step.p99", Run: "full", Value: 7, Unit: "ms", Stat: "p99", N: 2956, Commit: "7831f28a57", At: time.Date(2026, 11, 17, 10, 45, 0, 0, time.UTC)}
	encoded, err := json.Marshal(step)
	if err != nil {
		t.Fatal(err)
	}
	ownership := scorecard.Line{Metric: "p7.core.view.ownership_every_row", Run: "full", Value: 50, Unit: "ms", Stat: "p95", N: 200, Commit: "7831f28a57", At: time.Date(2026, 11, 17, 10, 46, 0, 0, time.UTC)}
	encodedOwnership, err := json.Marshal(ownership)
	if err != nil {
		t.Fatal(err)
	}
	whole := filepath.Join(t.TempDir(), "scorecard.jsonl")
	lines := append(append(data, append(encoded, '\n')...), append(encodedOwnership, '\n')...)
	if err := os.WriteFile(whole, lines, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := check(held, findings, whole, "--complete", "full"); code != 0 || strings.Contains(out, "missing") {
		t.Errorf("a complete full run with F36 listed: exit %d\n%s", code, out)
	}
	if code, out := check(held, t.TempDir(), nightly); code != 1 || !strings.Contains(out, "F36 is closed") {
		t.Errorf("with F36 closed: exit %d\n%s", code, out)
	}
	fixed := filepath.Join(t.TempDir(), "scorecard.jsonl")
	if err := os.WriteFile(fixed, []byte(strings.Replace(string(data), `"value":1095.208`, `"value":95`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, out := check(held, findings, fixed); code != 1 ||
		!strings.Contains(out, "remove the entry p7.core.view.machines_every_row@full (F36)") ||
		!strings.Contains(out, "1 known failure(s) now meet their limit") {
		t.Errorf("with F36 fixed and its entry kept: exit %d\n%s", code, out)
	}
	unthresholded := list(`[{"id": "p7.core.view.machines_every_row@nightly", "kind": "metric", "finding": "F36", "at_most": 2200, "reason": "r"}]`)
	if code, out := check(unthresholded, findings, nightly); code != 1 || !strings.Contains(out, "no threshold") {
		t.Errorf("an entry with no threshold: exit %d\n%s", code, out)
	}
}

// A broken known-failures list stops the quick gate: retry exits 2, which p7-run reads as
// final, never 1, which it reads as "measure again". check exits 1.
func TestRetryWithABrokenListIsFinal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	thresholds := filepath.Join(dir, "thresholds.json")
	if err := scorecard.WriteThresholds(thresholds, scorecard.Thresholds{"p7.q@quick": {Limit: 100, Unit: "ms", Better: scorecard.Lower, Noise: 0.5}}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "known-failures.json"), []byte(`[{"id": "p7.q@quick", "kind": "metric", "finding": "F1", "at_most": 2200, "reason": "r"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	card := filepath.Join(dir, "scorecard.jsonl")
	l := scorecard.Line{Metric: "p7.q", Run: "quick", Value: 500, Unit: "ms", Stat: "p95", N: 1, At: time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)}
	data, err := json.Marshal(l)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(card, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	for verb, want := range map[string]int{"retry": 2, "check": 1} {
		var out bytes.Buffer
		if code := run([]string{verb, "--thresholds", thresholds, "--findings", filepath.Join(dir, "none"), card}, &out, &out); code != want ||
			!strings.Contains(out.String(), "F1 is closed") {
			t.Errorf("%s with a closed finding: exit %d, want %d\n%s", verb, code, want, out.String())
		}
	}
}
