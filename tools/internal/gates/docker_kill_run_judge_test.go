package gates_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
)

// The kill gate's scenarios without a live engine: each serves an instance of its own whose
// label, prefix and sweep no other scenario shares, every name the kind and the contract
// take, and a harness serving any of them is the gate's.
func TestEachKillScenarioOwnsAnInstanceNoOtherShares(t *testing.T) {
	// The contract's instance ID (core/compute/src/identity.rs) and the kind's prefix
	// (providers/compute/docker/src/owner.rs): 64 characters at most, and a prefix of a-z, 0-9
	// and '-' that ends with '-' and holds no "--".
	instanceID := regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	prefix := regexp.MustCompile(`^[a-z0-9][a-z0-9-]*-$`)
	seen := map[string]string{}
	for _, s := range killScenarios {
		instance := scenarioInstance(s.name)
		p := engine{instance: instance}.prefix()
		if !instanceID.MatchString(instance) || len(p) > 64 || !prefix.MatchString(p) || strings.Contains(p, "--") {
			t.Errorf("%s: the instance %q or its prefix %q is one the contract or the kind refuses", s.name, instance, p)
		}
		if other, ok := seen[instance]; ok {
			t.Errorf("%s and %s share the instance %s", s.name, other, instance)
		}
		seen[instance] = s.name
		if !killFamily(instance) || !servesKillFamily(killConfigFor(instance)) {
			t.Errorf("%s: the family does not hold %s", s.name, instance)
		}
		for _, other := range killScenarios {
			if other.name == s.name {
				continue
			}
			// The kind names a machine's container prefix+machine, and a scenario's machines
			// start with its own name: one scenario's objects never carry another's label,
			// even where one name prefix holds the other's, as delete's holds delete-running's.
			theirs := engine{instance: scenarioInstance(other.name)}
			name := "/" + theirs.prefix() + other.name + "-1"
			mine := func(i string) bool { return i == instance }
			if owned(mine, theirs.instance, name) {
				t.Errorf("%s's sweep would remove %s's container %s", s.name, other.name, name)
			}
		}
	}
	if !servesKillFamily(killConfig) || servesKillFamily(strings.ReplaceAll(killConfig, killInstance, "forge-docker-test-killer")) ||
		servesKillFamily("instances:\n  - id: local\n") {
		t.Fatal("servesKillFamily holds a configuration that serves no kill gate instance, or misses one that does")
	}
	if killFamily("forge-docker-test-killer") || killFamily("local") || !killFamily(killInstance) {
		t.Fatal("killFamily holds an instance outside the family, or misses killInstance")
	}
	ours := func(i string) bool { return i == "forge-docker-test-kill-stop" }
	for _, c := range []struct {
		instance string
		names    []string
		want     bool
	}{
		{"forge-docker-test-kill-stop", []string{"/forge-docker-test-kill-stop-stop-1"}, true},
		{"forge-docker-test-kill-stop", []string{"forge-docker-test-kill-stop-stop-1.owner.dmn_x.0123456789ab"}, true},
		{"forge-docker-test-kill-stop", []string{"/withcontext-postgres"}, false},
		{"forge-docker-test-kill-start", []string{"/forge-docker-test-kill-stop-stop-1"}, false},
		{"", []string{"/forge-docker-test-kill-stop-stop-1"}, false},
	} {
		if got := owned(ours, c.instance, c.names...); got != c.want {
			t.Errorf("owned(%s, %v) = %v, want %v", c.instance, c.names, got, c.want)
		}
	}
}

// A scenario is resumed only from a pass of exactly what this run tests, and each part of
// the key that differs, a fresh run, a missing, damaged or failed record runs it again.
func TestAKillScenarioResumesOnlyFromAPassOfWhatThisRunTests(t *testing.T) {
	dir := t.TempDir()
	key := killPassKey{Scenario: "stop", Harness: "h1", Bundle: "b1", Gate: "g1", Engine: "Docker Engine 28.5.1 (API 1.51)"}
	if pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil || why != "runs now: no pass record" {
		t.Fatalf("with no record: %v %q", pass, why)
	}
	rows := []killRow{{Scenario: "stop", Verdict: "pass"}, {Scenario: "stop", Verdict: "pass"}}
	at := time.Date(2026, 11, 15, 21, 0, 0, 0, time.UTC)
	if err := writePass(dir, killPass{Key: key, Run: "20261115T210000Z", Commit: "abc123", At: at, Parallel: 4, Rows: rows}); err != nil {
		t.Fatal(err)
	}
	pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false)
	if pass == nil || pass.Run != "20261115T210000Z" || len(pass.Rows) != 2 || !strings.HasPrefix(why, "carried over from run 20261115T210000Z (commit abc123): the same forged-harness, sw-kind-docker bundle, gate test binary and Docker engine passed all 2 kills") {
		t.Fatalf("with a matching record: %v %q", pass, why)
	}
	if pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", true); pass != nil || !strings.Contains(why, "SOMEWHERE_DOCKER_KILL_FRESH=1") {
		t.Fatalf("a fresh run: %v %q", pass, why)
	}
	for part, changed := range map[string]killPassKey{
		"forged-harness":        {Scenario: "stop", Harness: "h2", Bundle: "b1", Gate: "g1", Engine: key.Engine},
		"sw-kind-docker bundle": {Scenario: "stop", Harness: "h1", Bundle: "b2", Gate: "g1", Engine: key.Engine},
		"gate test binary":      {Scenario: "stop", Harness: "h1", Bundle: "b1", Gate: "g2", Engine: key.Engine},
		"Docker engine":         {Scenario: "stop", Harness: "h1", Bundle: "b1", Gate: "g1", Engine: "Docker Engine 29.0.0 (API 1.52)"},
	} {
		if pass, why := resumeFrom(dir, changed, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil || why != "runs now: its pass record from run 20261115T210000Z tested another "+part {
			t.Errorf("another %s: %v %q", part, pass, why)
		}
	}
	// A record that holds a failed row, or none, is no pass, however it came to be written.
	if err := writePass(dir, killPass{Key: key, Run: "r2", Rows: []killRow{{Verdict: "pass"}, {Verdict: "FAIL: two starts"}}}); err != nil {
		t.Fatal(err)
	}
	if pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil || !strings.Contains(why, "a failed row") {
		t.Errorf("a failed row: %v %q", pass, why)
	}
	if err := writePass(dir, killPass{Key: key, Run: "r3"}); err != nil {
		t.Fatal(err)
	}
	if pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil || !strings.Contains(why, "no rows") {
		t.Errorf("no rows: %v %q", pass, why)
	}
	if err := os.WriteFile(filepath.Join(dir, "stop.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pass, why := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil || !strings.Contains(why, "does not decode") {
		t.Errorf("a damaged record: %v %q", pass, why)
	}
	// A scenario that runs again loses its record first, and forgetting none is no error.
	if err := forgetPass(dir, "stop"); err != nil {
		t.Fatal(err)
	}
	if err := forgetPass(dir, "stop"); err != nil {
		t.Fatal(err)
	}
	if pass, _ := resumeFrom(dir, key, "SOMEWHERE_DOCKER_KILL_FRESH", false); pass != nil {
		t.Fatal("a forgotten record still resumes")
	}
	if leftover, _ := filepath.Glob(filepath.Join(dir, "*.new")); len(leftover) != 0 {
		t.Fatalf("a write left %v", leftover)
	}
}

// The width: SOMEWHERE_DOCKER_KILL_PARALLEL when set, 1 keeping one at a time, and by default one
// for every four CPUs within the memory and the ceiling. The scenarios SOMEWHERE_DOCKER_KILL_ONLY
// chooses, and the targeted check's list of them, are the gate's own.
func TestTheKillGatesWidthComesFromTheHostOrTheSetting(t *testing.T) {
	for _, c := range []struct {
		env       string
		cpus      int
		available uint64
		want      int
	}{
		{"1", 16, 64 << 30, 1},
		{"6", 2, 0, 6},
		{"", 16, 0, killParallelMost},
		{"", 8, 0, 2},
		{"", 2, 0, 1},
		{"", 16, 1 << 30, 2},
		{"", 16, 100 << 20, 1},
		{"", 64, 1 << 40, killParallelMost},
	} {
		got, why, err := killParallel(c.env, c.cpus, c.available)
		if err != nil || got != c.want || why == "" {
			t.Errorf("killParallel(%q, %d, %d) = %d %q %v, want %d", c.env, c.cpus, c.available, got, why, err, c.want)
		}
	}
	for _, env := range []string{"0", "-2", "four"} {
		if _, _, err := killParallel(env, 16, 0); err == nil {
			t.Errorf("SOMEWHERE_DOCKER_KILL_PARALLEL=%s was taken", env)
		}
	}
	var names []string
	for _, s := range killScenarios {
		names = append(names, s.name)
	}
	wantScenarios := []string{
		"create", "restore", "start", "stop", "checkpoint", "delete", "delete-running",
		"revert", "revert-running", "fork", "retire", "pool-reset", "pool-fill",
	}
	if !slices.Equal(names, wantScenarios) {
		t.Fatalf("the gate's scenarios %v are not %v", names, wantScenarios)
	}
	chosen, err := chooseScenarios("create, stop")
	if err != nil || len(chosen) != 2 || chosen[0].name != "stop" || chosen[1].name != "create" {
		t.Fatalf("SOMEWHERE_DOCKER_KILL_ONLY=create,stop chose %v %v, not stop and create in the gate's order", chosen, err)
	}
	if _, err := chooseScenarios("stop,halt"); err == nil || !strings.Contains(err.Error(), "halt") {
		t.Fatalf("a misspelt scenario was taken: %v", err)
	}
}

// The live event log keeps each event once, whatever a reconnect repeats, and answers those
// from an instant on.
func TestTheEventLogKeepsEachEventOnce(t *testing.T) {
	l := liveLog(t, time.Unix(0, 0), nil)
	for _, e := range []dockerEvent{killEvent("create", "c1", 10), killEvent("start", "c1", 20), killEvent("start", "c1", 20), killEvent("stop", "c1", 20), killEvent("create", "c1", 10)} {
		l.add(e)
	}
	if len(l.events) != 3 || l.newest != 20 {
		t.Fatalf("the log holds %d events, newest %d: %+v", len(l.events), l.newest, l.events)
	}
	if got, unjudged := l.since(t, time.Unix(0, 15)); unjudged != "" || len(got) != 2 || got[0].Action != "start" || got[1].Action != "stop" {
		t.Fatalf("the events from 15 ns: %+v (%s)", got, unjudged)
	}
}

// A bounded tail catch-up extends to now+settle, merges late events without duplicating live
// ones, and falls back to history if the tail read fails.
func TestEventLogTailCatchUpUsesClockAndMerges(t *testing.T) {
	create, start := killEvent("create", "c1", instant(11).UnixNano()), killEvent("start", "c1", instant(21).UnixNano())
	l := liveLog(t, instant(0), nil)
	l.now, l.settle = func() time.Time { return instant(20) }, time.Second
	l.add(create)
	var gotFrom, gotUntil time.Time
	l.tail = func(from, until time.Time) ([]dockerEvent, error) {
		gotFrom, gotUntil = from, until
		return []dockerEvent{create, start}, nil
	}
	if got, unjudged := l.since(t, instant(10)); unjudged != "" || !gotFrom.Equal(instant(10)) || !gotUntil.Equal(instant(21)) || len(got) != 2 {
		t.Fatalf("tail catch-up: from=%v until=%v got=%+v unjudged=%q", gotFrom, gotUntil, got, unjudged)
	}
	read := 0
	fb := liveLog(t, instant(0), func(_, _ time.Time) ([]dockerEvent, error) {
		read++
		return []dockerEvent{killEvent("create", "setup", instant(5).UnixNano()), create, start}, nil
	})
	fb.now, fb.settle, fb.tail = func() time.Time { return instant(20) }, time.Second, func(_, _ time.Time) ([]dockerEvent, error) { return nil, errors.New("eof") }
	if got, unjudged := fb.since(t, instant(10)); unjudged != "" || read != 1 || len(got) != 2 {
		t.Fatalf("tail failure fallback: read=%d got=%+v unjudged=%q", read, got, unjudged)
	}
}

// killEvent is a container event of the gate's instance at the instant at, in nanoseconds.
func killEvent(action, id string, at int64) dockerEvent {
	var e dockerEvent
	e.Type, e.Action, e.TimeNano, e.Actor.ID = "container", action, at, id
	e.Actor.Attributes = map[string]string{instanceLabel: "kill-test"}
	return e
}

// liveLog is a log started at start whose stream was read at once, with history as the
// engine's own past events, and no wait before it answers.
func liveLog(t *testing.T, start time.Time, history func(from, until time.Time) ([]dockerEvent, error)) *eventLog {
	t.Helper()
	if history == nil {
		history = func(time.Time, time.Time) ([]dockerEvent, error) {
			t.Error("the log read the engine's history with no gap in the window")
			return nil, nil
		}
	}
	l := newEventLog("kill-test", start, history)
	l.settle = 0
	l.resumed(start.Add(-subscribeMargin))
	return l
}

// instant is an instant s seconds into the test's own clock.
func instant(s int64) time.Time { return time.Unix(1_000_000+s, 0) }

// A break inside a row is judged from the engine's history when that history reaches back
// to the row's start: it gives the events the stream lost, and the row is judged.
func TestABreakInARowIsJudgedFromAFullHistory(t *testing.T) {
	setup, create, start, other := killEvent("create", "setup", instant(5).UnixNano()), killEvent("create", "c1", instant(11).UnixNano()), killEvent("start", "c1", instant(12).UnixNano()), killEvent("create", "elsewhere", instant(13).UnixNano())
	other.Actor.Attributes = map[string]string{instanceLabel: "someone-else"}
	read := 0
	l := liveLog(t, instant(0), func(from, until time.Time) ([]dockerEvent, error) {
		read++
		if from.After(instant(10)) {
			t.Errorf("the history read starts at %v, after the row", from)
		}
		return []dockerEvent{setup, create, other, start}, nil
	})
	l.add(setup)
	l.add(create)
	l.broke(errors.New("the stream ended: unexpected EOF"))
	// The start was lost: the engine sent it while the stream was down.
	l.resumed(instant(13))
	got, unjudged := l.since(t, instant(10))
	if unjudged != "" || read != 1 {
		t.Fatalf("the row is not judged (%s), %d history reads", unjudged, read)
	}
	if len(got) != 2 || got[0].Action != "create" || got[1].Action != "start" {
		t.Fatalf("the row's events: %+v", got)
	}
	tr := truth{actions: map[string]int{}}
	for _, e := range got {
		tr.actions[e.Action]++
	}
	if tr.actions["start"] != 1 {
		t.Fatalf("the lost start is not recovered: %v", tr.actions)
	}
}

// A break inside a row whose history no longer reaches back to the row's start leaves the
// row not judged, which never passes, whatever else it shows; so is a row that ends while the
// stream is down.
func TestABreakInARowWithTruncatedHistoryIsNotJudged(t *testing.T) {
	truncated := func(time.Time, time.Time) ([]dockerEvent, error) {
		return []dockerEvent{killEvent("start", "c1", instant(12).UnixNano())}, nil
	}
	l := liveLog(t, instant(0), truncated)
	l.add(killEvent("create", "c1", instant(11).UnixNano()))
	l.broke(errors.New("the stream ended: EOF"))
	l.resumed(instant(14))
	_, unjudged := l.since(t, instant(10))
	if !strings.Contains(unjudged, "does not reach back") {
		t.Fatalf("the row is judged: %q", unjudged)
	}
	s := killScenarios[0]
	if v := judge(s, s.expected(), contract.Operation{State: contract.OperationStateSucceeded}, truth{actions: map[string]int{}, unjudged: unjudged}, "confirmed x"); !strings.HasPrefix(v, "not judged: ") {
		t.Fatalf("the verdict is %q", v)
	}

	down := liveLog(t, instant(0), truncated)
	down.add(killEvent("create", "c1", instant(11).UnixNano()))
	down.broke(errors.New("the stream ended: EOF"))
	if _, unjudged := down.since(t, instant(10)); unjudged == "" {
		t.Fatal("a row that ends while the stream is down is judged")
	}

	broken := liveLog(t, instant(0), func(time.Time, time.Time) ([]dockerEvent, error) { return nil, errors.New("refused") })
	broken.broke(errors.New("the stream ended: EOF"))
	if _, unjudged := broken.since(t, instant(10)); !strings.Contains(unjudged, "could not be read") {
		t.Fatalf("a row whose history cannot be read: %q", unjudged)
	}
}

// A break outside every row changes nothing: the row is judged from the live log alone.
func TestABreakOutsideARowChangesNothing(t *testing.T) {
	l := liveLog(t, instant(0), nil)
	l.add(killEvent("create", "setup", instant(2).UnixNano()))
	l.broke(errors.New("the stream ended: EOF"))
	l.resumed(instant(3))
	l.add(killEvent("create", "c1", instant(11).UnixNano()))
	got, unjudged := l.since(t, instant(10))
	if unjudged != "" || len(got) != 1 || got[0].Actor.ID != "c1" {
		t.Fatalf("the row's events: %+v (%s)", got, unjudged)
	}
}

// The log's first gap stays open until the stream is first read, so a row that starts
// before then, or within subscribeMargin of it, is judged from the engine's history.
func TestTheStreamsStartIsAGap(t *testing.T) {
	read := 0
	l := newEventLog("kill-test", instant(0), func(time.Time, time.Time) ([]dockerEvent, error) {
		read++
		return []dockerEvent{killEvent("create", "setup", instant(0).UnixNano())}, nil
	})
	l.settle = 0
	l.resumed(instant(5))
	if _, unjudged := l.since(t, instant(5)); unjudged != "" || read != 1 {
		t.Fatalf("a row within the margin: %q, %d history reads", unjudged, read)
	}
	if _, _ = l.since(t, instant(7)); read != 1 {
		t.Fatalf("a row after the margin read the history")
	}
}

// A body that stops decoding mid-stream is a break: the log opens a gap from its newest
// event, and the events before it are kept.
func TestADecodeErrorIsABreak(t *testing.T) {
	l := newEventLog("kill-test", instant(0), nil)
	first, _ := json.Marshal(killEvent("create", "c1", instant(1).UnixNano()))
	open := func(context.Context, int64) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(string(first) + "\n{\"Type\": ")), nil
	}
	err := l.read(context.Background(), open)
	if err == nil {
		t.Fatal("a broken body read to its end")
	}
	l.broke(err)
	if len(l.events) != 1 || len(l.gaps) != 2 || !l.gaps[1].to.IsZero() || !l.gaps[1].from.Equal(instant(1)) {
		t.Fatalf("the log after the break: events %+v, gaps %+v", l.events, l.gaps)
	}
	select {
	case <-l.reading:
	default:
		t.Fatal("the stream was read but the log does not say so")
	}
}

// The record lists every scenario in the gate's order, whatever order they ended in, with
// its kills, failures and how it ran, and holds a scenario that ran beside others out of the
// scorecard.
func TestTheKillRecordListsEachScenarioInTheGatesOrder(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.md")
	t.Setenv("SOMEWHERE_DOCKER_KILL_RECORD", path)
	scorecardFile := filepath.Join(t.TempDir(), "scorecard.jsonl")
	t.Setenv("SOMEWHERE_SCORECARD", scorecardFile)
	plan := dockerPlan{gate: dockerKillGate, run: "20261115T220000Z", commit: "abc123", parallel: 4, why: "4 at once"}
	for _, name := range []string{"create", "stop", "fork"} {
		plan.scenarios = append(plan.scenarios, killPlanned[killScenario]{name: name, scenario: killScenario{name: name}})
	}
	earlier := &killPass{Key: killPassKey{Scenario: "stop", Harness: strings.Repeat("a", 64), Gate: "g1"}, Run: "20261115T200000Z", Commit: "def456", Rows: []killRow{{Scenario: "stop", Death: "boundary 1 of 1", Verdict: "pass"}}}
	results := []killResult{
		{started: true, complete: true, rows: []killRow{{Scenario: "create", Verdict: "pass", SettledMs: 900}, {Scenario: "create", Verdict: "FAIL: two creates", SettledMs: 800}}},
		{resumed: earlier, rows: earlier.Rows},
		{},
	}
	plan.record(t, results, nil)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	order := []string{"| create | 2 | 1 | now |", "| stop | 1 | 0 | carried over from run 20261115T200000Z (commit def456", "| fork | 0 | 0 | not run",
		"The kills run now:", "The kills carried over from earlier runs, not run now:",
		"stop, carried over from run 20261115T200000Z (commit def456, 0001-01-01T00:00:00Z), keyed by forged-harness aaaaaaaaaaaa; gate test binary g1:",
		"| stop | boundary 1 of 1 |"}
	last := -1
	for _, line := range order {
		at := strings.Index(text, line)
		if at <= last {
			t.Fatalf("the record does not hold %q after the line before it:\n%s", line, text)
		}
		last = at
	}
	if !strings.Contains(text, "3 kills, 1 failed: 2 run now, 1 carried over from earlier runs and not run now.") {
		t.Fatalf("the totals:\n%s", text)
	}
	if !strings.Contains(text, "did not finish every scenario") {
		t.Fatalf("the record does not say why the scorecard has no timings:\n%s", text)
	}
	if _, err := os.Stat(strings.TrimSuffix(path, ".md") + ".json"); err != nil {
		t.Fatalf("the record's JSON: %v", err)
	}
	// Every scenario finished, four at once: still no timings for the scorecard.
	results[2] = killResult{started: true, complete: true, rows: []killRow{{Scenario: "fork", Verdict: "pass", SettledMs: 700}}}
	plan.record(t, results, nil)
	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "up to 4 scenarios at once") {
		t.Fatalf("the record does not say the timings ran four at once:\n%s", data)
	}
	if _, err := os.Stat(scorecardFile); err == nil {
		t.Fatal("timings measured four at once reached the scorecard")
	}
	// One at a time, they do.
	plan.parallel = 1
	plan.record(t, results, nil)
	if _, err := os.Stat(scorecardFile); err != nil {
		t.Fatalf("timings measured one at a time did not reach the scorecard: %v", err)
	}
}
