package gates_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The scenarios run in ascending order of kills, ties by name, each scenario's kills counted
// as the gate makes them.
func TestTheKillGateRunsItsCheapestScenariosFirst(t *testing.T) {
	want := []string{"checkpoint", "delete", "start", "stop", "delete-running", "retire", "create", "restore", "revert", "revert-running", "pool-reset", "fork", "pool-fill"}
	kills := []int{11, 11, 11, 11, 14, 33, 40, 40, 51, 66, 88, 169, 178}
	chosen, err := chooseScenarios("")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	total := 0
	for i, s := range chosen {
		names = append(names, s.name)
		if s.whole() != kills[i] {
			t.Errorf("%s makes %d kills, not the %d of 14 November 2026", s.name, s.whole(), kills[i])
		}
		total += s.whole()
	}
	if !slices.Equal(names, want) || total != 723 {
		t.Fatalf("the order %v with %d kills, not %v with 723", names, total, want)
	}
}

// A scenario ends at its first failed row; the rows after it are not run, and the record
// names them as not run and the scenario as ended there. Its rows hold the failed one, so no
// pass is kept or carried over.
func TestAKillScenarioEndsAtItsFirstFailedRow(t *testing.T) {
	var ran []string
	failed := false
	var steps []killStep
	for _, death := range []string{"boundary 1 of 3", "boundary 2 of 3", "boundary 3 of 3", "after the answer, before the receipt"} {
		steps = append(steps, killStep{death, func() {
			ran = append(ran, death)
			failed = failed || death == "boundary 2 of 3"
		}})
	}
	stopped, notRun := runRows(steps, func() bool { return failed })
	if stopped != "boundary 2 of 3" || !slices.Equal(ran, []string{"boundary 1 of 3", "boundary 2 of 3"}) || !slices.Equal(notRun, []string{"boundary 3 of 3", "after the answer, before the receipt"}) {
		t.Fatalf("stopped at %q after %v, not run %v", stopped, ran, notRun)
	}
	ran, failed = nil, false
	if stopped, notRun := runRows(steps[:1], func() bool { return failed }); stopped != "" || notRun != nil || len(ran) != 1 {
		t.Fatalf("a passing run stopped at %q, not run %v", stopped, notRun)
	}

	rows := []killRow{{Scenario: "stop", Death: "boundary 1 of 3", Verdict: "pass"}, {Scenario: "stop", Death: "boundary 2 of 3", Verdict: "FAIL: invariant owner_changes_only_at_a_reacquire: x"}}
	path := filepath.Join(t.TempDir(), "record.md")
	t.Setenv("SOMEWHERE_DOCKER_KILL_RECORD", path)
	t.Setenv("SOMEWHERE_SCORECARD", filepath.Join(t.TempDir(), "scorecard.jsonl"))
	plan := dockerPlan{gate: dockerKillGate, run: "r1", parallel: 1, why: "one at a time", scenarios: []killPlanned[killScenario]{{name: "stop"}}}
	plan.record(t, []killResult{{started: true, rows: rows, stopped: stopped, notRun: notRun}}, nil)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if text := string(data); !strings.Contains(text, "| stop | 2 | 1 | now, and it ended at its first failed row, boundary 2 of 3: 2 later kills not run |") ||
		!strings.Contains(text, "Not run: boundary 3 of 3; after the answer, before the receipt.") {
		t.Fatalf("the record:\n%s", text)
	}
	if allPassed(false, rows) {
		t.Fatal("a stopped scenario's rows count as passed, so its pass would be kept")
	}
}

// Eight passes, remainders 0 to 7, run every boundary exactly once, at most one in eight each,
// whatever the count; a whole pass runs them all.
func TestEightSampledPassesCoverEveryBoundaryOnce(t *testing.T) {
	for _, total := range []int{0, 1, 7, 8, 9, 156, 164, 169, 178} {
		seen := map[int]int{}
		for r := range sampleEvery {
			run := killSample{every: sampleEvery, remainder: r}.boundaries(total)
			if len(run) > (total+sampleEvery-1)/sampleEvery {
				t.Errorf("%d boundaries, remainder %d: %d run", total, r, len(run))
			}
			for _, n := range run {
				seen[n]++
			}
		}
		for n := 1; n <= total; n++ {
			if seen[n] != 1 {
				t.Errorf("%d boundaries: boundary %d ran %d times in eight passes", total, n, seen[n])
			}
		}
		if len(seen) != total || len(killSample{}.boundaries(total)) != total {
			t.Errorf("%d boundaries: eight passes ran %d, a whole one %d", total, len(seen), len(killSample{}.boundaries(total)))
		}
	}
}

// dockerPlanned is the plan of every scenario over the pass records in dir, keyed by tested.
func dockerPlanned(t *testing.T, only, dir string, fresh bool) (dockerPlan, map[string]killPlanned[killScenario]) {
	t.Helper()
	plan, err := dockerKillPlan(only, dir, fresh, killPassKey{Harness: "h", Gate: "g"})
	if err != nil {
		t.Fatal(err)
	}
	named := map[string]killPlanned[killScenario]{}
	for _, p := range plan.scenarios {
		named[p.name] = p
	}
	return plan, named
}

// Outside a cut fork and pool-fill run one boundary in eight, starting by the kills they run
// now; the remainder follows each scenario's last sampled pass, which is never carried over,
// so eight passes cover every boundary, whatever record is missing. A whole pass covers any
// sample. A pass that ran nothing sampled is not labelled or kept from the scorecard, and one
// that did says so in its record and gives the scorecard nothing.
func TestTheSampleRotatesAndNeverStandsForAWholePass(t *testing.T) {
	dir := t.TempDir()
	if plan, _ := dockerPlanned(t, "", dir, true); plan.partial != "" || !strings.HasPrefix(plan.why, "723 of 723 kills planned, 0% fewer; every boundary: SOMEWHERE_DOCKER_KILL_FRESH=1") {
		t.Fatalf("a fresh plan: %q %q", plan.partial, plan.why)
	}
	var fork killPlanned[killScenario]
	for pass := range sampleEvery + 1 {
		plan, named := dockerPlanned(t, "", dir, false)
		plan.parallel, fork = 4, named["fork"]
		if fork.resumed != nil || fork.scenario.sample.remainder != pass%sampleEvery || !strings.Contains(plan.why, "kills planned, 38% fewer; SAMPLED, not a cut: fork and pool-fill") ||
			pass == 0 && !strings.HasPrefix(plan.why, "444 of 723") || plan.gate.weights["fork"] > 33 || plan.gate.weights["pool-reset"] != 88 || plan.startOrder()[0] != slices.IndexFunc(plan.scenarios, func(p killPlanned[killScenario]) bool { return p.name == "pool-reset" }) {
			t.Fatalf("pass %d: fork %+v, %q, weights %v", pass, fork.scenario.sample, plan.why, plan.gate.weights)
		}
		plan.keepPass(t, fork, []killRow{{Verdict: "pass"}}, "")
	}
	if err := forgetPass(dir, "fork"); err != nil {
		t.Fatal(err)
	}
	if _, named := dockerPlanned(t, "", dir, false); named["fork"].scenario.sample.remainder != 0 {
		t.Fatal("a missing record froze the rotation")
	}
	if err := writePass(dir, killPass{Key: killPassKey{Scenario: "fork", Harness: "h", Gate: "g"}, Run: "r1", Rows: []killRow{{Verdict: "pass"}}}); err != nil {
		t.Fatal(err)
	}
	plan, named := dockerPlanned(t, "", dir, false)
	if named["fork"].resumed == nil || named["fork"].scenario.sample.every != 0 || plan.partial != "SAMPLED, not a cut: pool-fill run one boundary in eight" {
		t.Fatalf("a whole pass did not cover fork's sample: %+v %q", named["fork"], plan.partial)
	}
	if only, _ := dockerPlanned(t, "stop,fork", dir, false); only.partial != "" || strings.Contains(only.why, "SAMPLED") {
		t.Fatalf("a run that samples nothing: %q %q", only.partial, only.why)
	}
	scorecardFile := filepath.Join(t.TempDir(), "scorecard.jsonl")
	t.Setenv("SOMEWHERE_DOCKER_KILL_RECORD", filepath.Join(t.TempDir(), "record.md"))
	t.Setenv("SOMEWHERE_SCORECARD", scorecardFile)
	plan.parallel, plan.scenarios = 1, plan.scenarios[:1]
	plan.record(t, []killResult{{started: true, complete: true, rows: []killRow{{Scenario: "checkpoint", Verdict: "pass", SettledMs: 900}}}}, nil)
	if data, _ := os.ReadFile(os.Getenv("SOMEWHERE_DOCKER_KILL_RECORD")); !strings.Contains(string(data), "; SAMPLED, not a cut: pool-fill") || !strings.Contains(string(data), "The scorecard gets none of these timings: SAMPLED") {
		t.Fatalf("the record:\n%s", data)
	}
	if _, err := os.Stat(scorecardFile); err == nil {
		t.Fatal("a sampled pass reached the scorecard")
	}
}

// A cut runs every boundary until every scenario has a whole pass of the same binaries from a
// run of the cut: an earlier whole pass is neither carried over nor counted, and a sampled one
// is never whole.
func TestACutClosesOnlyOnWholePassesOfItsOwnRuns(t *testing.T) {
	dir := t.TempDir()
	write := func(run, mode string) {
		for _, s := range killScenarios {
			key := killPassKey{Scenario: s.name, Harness: "h", Gate: "g"}
			if s.name == "fork" {
				key.Mode = mode
			}
			if err := writePass(dir, killPass{Key: key, Run: run, Rows: []killRow{{Verdict: "pass"}}}); err != nil {
				t.Fatal(err)
			}
		}
	}
	write("20261118T100000Z", "")
	if err := openCut(dir, dockerPlan{run: "20261118T110000Z"}); err != nil {
		t.Fatal(err)
	}
	plan, named := dockerPlanned(t, "", dir, false)
	if plan.partial != "" || named["stop"].resumed != nil || !strings.Contains(named["stop"].why, "older than the cut of run 20261118T110000Z") {
		t.Fatalf("an open cut carried an earlier pass over or sampled: %q %+v", plan.partial, named["stop"])
	}
	tested := killPassKey{Harness: "h", Gate: "g"}
	for _, c := range []struct {
		run, mode string
		closed    bool
	}{{"20261118T100000Z", "", false}, {"20261118T120000Z", killSample{every: sampleEvery}.mode(), false}, {"20261118T120000Z", "", true}} {
		write(c.run, c.mode)
		if closed, err := closeCut(dir, tested); closed != c.closed || err != nil {
			t.Fatalf("passes of run %s, fork %q: closed %v %v", c.run, c.mode, closed, err)
		}
	}
	if cut, _ := readPass(dir, "cut"); cut != nil {
		t.Fatal("the cut marker is left")
	}
}

// The breach text is the kernel's: forge-kernel's step_an_ended_attempt_never_reopens test's
// panic, captured on 18 November 2026, with the driver thread's name. Each breach fails the
// row whose daemon printed it, however late it is read: the dry run's gets a row of its own,
// one printed by a row's recovering daemon and read at the next restart fails that row, and
// one the last daemon prints only at its exit keeps the pass record, the sample and the cut
// as they were.
func TestABreachFailsTheRowWhoseDaemonPrintedItAndKeepsThePassAway(t *testing.T) {
	breach := func(name string) string {
		return "2026-11-18T10:00:00Z INFO a check of invariant identity_never_changes ran\n\nthread 'forge-driver' (3657464) panicked at core/kernel/src/invariant.rs:430:9:\n" +
			"invariant " + name + ": Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's attempt-1 went from Answered to Open at the note entry 4187\n" +
			"note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n"
	}
	if got := invariantBreaches(breach("an_ended_attempt_never_reopens") + "no invariant here\n"); len(got) != 1 || !strings.HasPrefix(got[0], "invariant an_ended_attempt_never_reopens: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's") {
		t.Fatalf("the breaches: %q", got)
	}
	fork := killScenarios[slices.IndexFunc(killScenarios, func(s killScenario) bool { return s.name == "fork" })]
	d := &killDriver{daemon: "the dry run"}
	d.readStderr(breach("a_dry"))
	d.started("boundary 1 of 2")
	d.rows = append(d.rows, killRow{Death: "boundary 1 of 2", Verdict: "pass"})
	d.readStderr(breach("b_recovering")) // read at boundary 2's restart, printed by boundary 1's daemon
	d.started("boundary 2 of 2")
	d.rows = append(d.rows, killRow{Death: "boundary 2 of 2", Verdict: "pass"})
	if d.judgeBreaches(fork); !strings.HasPrefix(d.rows[0].Verdict, "FAIL: invariant b_recovering") || d.rows[1].Verdict != "pass" ||
		d.rows[2].Death != "the dry run" || !strings.HasPrefix(d.rows[2].Verdict, "FAIL: invariant a_dry") {
		t.Fatalf("the rows: %+v", d.rows)
	}
	if ended := endedAt(d.rows, "boundary 2 of 2"); ended != "boundary 1 of 2" || endedAt(d.rows, "") != "" {
		t.Fatalf("the scenario ended at %q, not the row its breach failed", ended)
	}
	// The last daemon prints its breach at exit; it is read after the rows and again in the
	// cleanup, once each line.
	d.rows = []killRow{{Death: "boundary 1 of 2", Verdict: "pass"}, {Death: "boundary 2 of 2", Verdict: "pass"}}
	d.readStderr(breach("c_at_exit"))
	d.readStderr(breach("c_at_exit"))
	dir := t.TempDir()
	if err := openCut(dir, dockerPlan{run: "r0"}); err != nil {
		t.Fatal(err)
	}
	p := killPlanned[killScenario]{name: "fork", scenario: fork, key: killPassKey{Scenario: "fork", Harness: "h", Gate: "g", Mode: killSample{every: sampleEvery}.mode()}}
	if d.judgeBreaches(fork); d.rows[1].Verdict != "FAIL: invariant c_at_exit: Operation op_01JBQ8M7A4C6E8G0J274N6Q8S0's attempt-1 went from Answered to Open at the note entry 4187; pass" {
		t.Fatalf("the late breach: %+v", d.rows)
	}
	dockerPlan{passes: dir, run: "r1"}.keepPass(t, p, d.rows, "")
	if pass, _ := readPass(dir, "fork"); pass != nil || nextRemainder(dir, "fork") != 0 {
		t.Fatal("a scenario whose last daemon breached kept its pass or moved its sample on")
	}
	if closed, _ := closeCut(dir, killPassKey{Harness: "h", Gate: "g"}); closed {
		t.Fatal("the cut closed")
	}
	// A breach read only in the cleanup, after the pass was written, takes away this run's
	// record and no other run's.
	dockerPlan{passes: dir, run: "r2"}.keepPass(t, p, []killRow{{Verdict: "pass"}}, "")
	if err := dropPass(dir, "fork", "r3"); err != nil || nextRemainder(dir, "fork") != 1 {
		t.Fatalf("another run's record was dropped: %v", err)
	}
	if err := dropPass(dir, "fork", "r2"); err != nil || nextRemainder(dir, "fork") != 0 {
		t.Fatalf("this run's record was kept: %v", err)
	}
}

// A sampled run that fails keeps the record before it, so its remainder runs again until it
// passes and none after it is skipped: with runs 5 and 6 failing, s0 s1 s2 s3 s4 s5! s5! s5 s6
// s7; a whole run forgets its record first.
func TestAFailedSampledRunRepeatsItsRemainder(t *testing.T) {
	dir := t.TempDir()
	var got []int
	for run := range 10 {
		plan, named := dockerPlanned(t, "fork", dir, false)
		fork := named["fork"]
		got = append(got, fork.scenario.sample.remainder)
		if err := startScenario(dir, fork.scenario); err != nil {
			t.Fatal(err)
		}
		if run != 5 && run != 6 {
			plan.keepPass(t, fork, []killRow{{Verdict: "pass"}}, "")
		}
	}
	if !slices.Equal(got, []int{0, 1, 2, 3, 4, 5, 5, 5, 6, 7}) {
		t.Fatalf("the remainders: %v", got)
	}
	if err := startScenario(dir, killScenario{name: "fork"}); err != nil || nextRemainder(dir, "fork") != 0 {
		t.Fatalf("a whole run kept the record: %v", err)
	}
}
