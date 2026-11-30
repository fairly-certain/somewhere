package gates_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// mustAcquire takes a lock that no one else holds, and fails if it had to wait.
func mustAcquire(t *testing.T, path string, how int) func() {
	t.Helper()
	release, err := acquire(path, how, func() { t.Fatalf("%s waited", path) })
	if err != nil {
		t.Fatal(err)
	}
	return release
}

// acquireLater takes the lock in the background, and answers a channel that is closed once
// it holds it and whether it had to wait.
func acquireLater(t *testing.T, path string, how int) (<-chan func(), <-chan struct{}) {
	t.Helper()
	held := make(chan func(), 1)
	waited := make(chan struct{})
	go func() {
		release, err := acquire(path, how, func() { close(waited) })
		if err != nil {
			t.Error(err)
			return
		}
		held <- release
	}()
	return held, waited
}

// expectWaiting answers once the background lock has waited and does not hold the lock yet.
func expectWaiting(t *testing.T, what string, held <-chan func(), waited <-chan struct{}) {
	t.Helper()
	select {
	case <-waited:
	case release := <-held:
		release()
		t.Fatalf("%s did not wait", what)
	case <-time.After(5 * time.Second):
		t.Fatalf("%s neither waited nor took the lock", what)
	}
	select {
	case release := <-held:
		release()
		t.Fatalf("%s took the lock while it was held", what)
	case <-time.After(100 * time.Millisecond):
	}
}

// expectHeld answers once the background lock holds the lock, and releases it.
func expectHeld(t *testing.T, what string, held <-chan func()) {
	t.Helper()
	select {
	case release := <-held:
		release()
	case <-time.After(5 * time.Second):
		t.Fatalf("%s never took the lock", what)
	}
}

// The lock modes: ordinary gates share the Firecracker lock, so they run at once; the
// runtime-kill gate's exclusive hold waits for every one of them, and they wait for it. Two
// runs on different machines hold their machines' locks at once, and two runs on one machine
// wait for each other.
func TestTheFirecrackerGatesLockSharedAndEachMachineAlone(t *testing.T) {
	dir := t.TempDir()
	host := filepath.Join(dir, "forge-firecracker-live-gate.lock")

	kill, trackd := mustAcquire(t, host, syscall.LOCK_SH), mustAcquire(t, host, syscall.LOCK_SH)
	held, waited := acquireLater(t, host, syscall.LOCK_EX)
	expectWaiting(t, "the runtime-kill gate beside two gates", held, waited)
	kill()
	expectWaiting(t, "the runtime-kill gate beside one gate", held, waited)
	trackd()
	expectHeld(t, "the runtime-kill gate alone", held)

	runtimeKill := mustAcquire(t, host, syscall.LOCK_EX)
	held, waited = acquireLater(t, host, syscall.LOCK_SH)
	expectWaiting(t, "a gate while the runtime-kill gate runs", held, waited)
	runtimeKill()
	expectHeld(t, "a gate after the runtime-kill gate", held)

	revert := mustAcquire(t, machineLock(dir, "o6-test-trackd-revert"), syscall.LOCK_EX)
	broker := mustAcquire(t, machineLock(dir, "o6-test-broker"), syscall.LOCK_EX)
	held, waited = acquireLater(t, machineLock(dir, "o6-test-trackd-revert"), syscall.LOCK_EX)
	expectWaiting(t, "a second run on o6-test-trackd-revert", held, waited)
	revert()
	expectHeld(t, "the second run on o6-test-trackd-revert", held)
	broker()
}

// The watch notes another run's machine only while that run holds its lock, never the gate's
// own machines, and its probe leaves the lock with its holder.
func TestTheWatchNotesOtherGatesMachinesInUse(t *testing.T) {
	dir := t.TempDir()
	broker := mustAcquire(t, machineLock(dir, "o6-test-broker"), syscall.LOCK_EX)
	own := mustAcquire(t, machineLock(dir, "o6-test-trackd-revert"), syscall.LOCK_EX)
	defer own()
	mustAcquire(t, machineLock(dir, "o6-test-kill-start"), syscall.LOCK_EX)() // used and ended
	if err := os.WriteFile(filepath.Join(dir, "unrelated.lock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	w := newBesideWatch(dir, []string{"o6-test-trackd-revert", "o6-test-trackd-fork"})
	w.probe()
	if got := w.names(); !slices.Equal(got, []string{"a gate on o6-test-broker"}) {
		t.Fatalf("the watch saw %v", got)
	}
	held, waited := acquireLater(t, machineLock(dir, "o6-test-broker"), syscall.LOCK_EX)
	expectWaiting(t, "a second run on o6-test-broker after the probe", held, waited)
	broker()
	expectHeld(t, "the second run on o6-test-broker", held)
	// What was seen once stays seen: the gate ran beside it.
	w.probe()
	if got := w.names(); len(got) != 1 {
		t.Fatalf("the watch forgot what it saw: %v", got)
	}
}

// The runtime's identity is its pinned binary's digest from the unit and its status; without
// either, there is none, and the gate keeps no pass.
func TestTheRuntimesIdentityNamesItsPinnedBinaryAndRegistry(t *testing.T) {
	digest := strings.Repeat("b6", 32)
	status := fcStatus{Protocol: 1, RegistrySchema: 72, RegistryID: "0123456789abcdef0123456789abcdef"}
	for _, binName := range []string{"somewhere", "sw-machined"} {
		execStart := "{ path=/usr/local/lib/somewhere/runtime/" + digest + "/" + binName + " ; argv[]=/usr/local/lib/somewhere/runtime/" + digest + "/" + binName + " internal machined ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
		got, err := runtimeIdentity(status, execStart)
		if err != nil || got != "binary sha256 "+digest+", protocol 1, registry schema 72, registry 0123456789abcdef0123456789abcdef" {
			t.Fatalf("runtimeIdentity(%s) = %q %v", binName, got, err)
		}
	}
	execStart := "{ path=/usr/local/lib/somewhere/runtime/" + digest + "/sw-machined ; argv[]=/usr/local/lib/somewhere/runtime/" + digest + "/sw-machined internal machined ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
	for _, c := range []struct {
		status    fcStatus
		execStart string
	}{
		{status, "{ path=/home/someone/forge ; argv[]=/home/someone/forge internal machined }"},
		{status, ""},
		{fcStatus{Protocol: 1, RegistrySchema: 72}, execStart},
		{fcStatus{RegistryID: "x"}, execStart},
	} {
		if got, err := runtimeIdentity(c.status, c.execStart); err == nil {
			t.Errorf("runtimeIdentity(%+v, %q) = %q", c.status, c.execStart, got)
		}
	}
	other := status
	other.RegistrySchema = 73
	if a, _ := runtimeIdentity(status, execStart); a == func() string { b, _ := runtimeIdentity(other, execStart); return b }() {
		t.Fatal("two registry schemas give one identity")
	}
}

// SOMEWHERE_FIRECRACKER_KILL_ONLY is shared by the kill and track D gates: a name of the other
// gate leaves this one with nothing, and a name in neither is refused.
func TestTheFirecrackerScenariosAreChosenByName(t *testing.T) {
	name := func(s tdScenario) string { return s.name }
	all, err := chooseNamed("", tdScenarios, name, fcKillNames())
	if err != nil || len(all) != len(tdScenarios) {
		t.Fatalf("none named: %v %v", all, err)
	}
	two, err := chooseNamed("fork, checkpoint", tdScenarios, name, fcKillNames())
	if err != nil || len(two) != 2 || two[0].name != "checkpoint" || two[1].name != "fork" {
		t.Fatalf("fork,checkpoint chose %v %v, not checkpoint and fork in the gate's order", two, err)
	}
	none, err := chooseNamed("start", tdScenarios, name, fcKillNames())
	if err != nil || len(none) != 0 {
		t.Fatalf("the kill gate's start chose %v %v in track D", none, err)
	}
	if _, err := chooseNamed("checkpoint,halt", tdScenarios, name, fcKillNames()); err == nil || !strings.Contains(err.Error(), "halt") {
		t.Fatalf("a misspelt scenario was taken: %v", err)
	}
}

// Each scenario's machine is its own: names the runtime and the CLI take, under the gate's
// prefix, distinct from every other gate's machine, and no scenario's copies carry another
// scenario's machine as their prefix.
func TestEachFirecrackerScenarioHasAMachineNoOtherShares(t *testing.T) {
	name := regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`) // machineNamePattern and the CLI's namePattern
	machines := map[string]string{o6Machine: "the runtime-kill gate", tdBroker: "the broker gate", tdBroker + "-copied": "the broker gate's copy"}
	var scenarioMachines []string
	for _, s := range fcScenarios {
		scenarioMachines = append(scenarioMachines, fcKillMachine(s.name))
	}
	for _, s := range tdScenarios {
		scenarioMachines = append(scenarioMachines, tdMachineFor(s.name))
	}
	for _, m := range scenarioMachines {
		if other, ok := machines[m]; ok {
			t.Fatalf("%s is also %s's", m, other)
		}
		machines[m] = "a scenario"
		copied := m + "-copy-999"
		if !strings.HasPrefix(m, o6Prefix) || !name.MatchString(m) || !name.MatchString(copied) {
			t.Errorf("%s or its copy %s is a name the gate or the runtime refuses", m, copied)
		}
		for _, other := range scenarioMachines {
			if other != m && strings.HasPrefix(other+"-copy-1", m+"-copy-") {
				t.Errorf("%s's copies match %s's", other, m)
			}
		}
	}
	dir := t.TempDir()
	seen := map[string]bool{}
	for m := range machines {
		lock := machineLock(dir, m)
		if seen[lock] || lock == filepath.Join(dir, filepath.Base(firecrackerLiveLock)) {
			t.Fatalf("%s's lock %s is another's", m, lock)
		}
		seen[lock] = true
	}
}

// A row's truth is its own machine's records: another machine's captures, restores, clones
// and unfinished records, of another scenario or gate beside it, do not count.
func TestATrackDRowCountsOnlyItsOwnMachinesRecords(t *testing.T) {
	const mine, theirs = "m1", "m2"
	machine := tdMachineFor("fork")
	before := tdState{
		captures: map[string]tdCapture{"c-old": {ID: "c-old", MachineID: mine, Stage: "captured"}},
		restores: map[string]tdRecord{}, clones: map[string]tdRecord{},
	}
	now := tdState{
		captures: map[string]tdCapture{
			"c-old":   {ID: "c-old", MachineID: mine, Stage: "retired"},
			"c-new":   {ID: "c-new", MachineID: mine, Stage: "captured"},
			"c-them":  {ID: "c-them", MachineID: theirs, Stage: "planned"},
			"c-them2": {ID: "c-them2", MachineID: theirs, Stage: "retired"},
		},
		restores: map[string]tdRecord{
			"r-mine": {ID: "r-mine", MachineID: mine, Stage: "ready"},
			"r-them": {ID: "r-them", MachineID: theirs, Stage: "restoring"},
		},
		clones: map[string]tdRecord{},
	}
	clone := func(capture, name string) tdRecord {
		var r tdRecord
		r.CaptureID = capture
		r.Machine.Spec.Name = name
		return r
	}
	now.clones["g-of-mine"] = clone("c-new", "o6-test-anything")
	now.clones["g-named-mine"] = clone("", machine+"-copy-3")
	now.clones["g-them"] = clone("c-them", tdMachineFor("checkpoint")+"-copy-1")
	tr := truthFor(mine, machine, before, now)
	if !slices.Equal(tr.newCaptures, []string{"c-new"}) || !slices.Equal(tr.retired, []string{"c-old"}) ||
		!slices.Equal(tr.newRestores, []string{"r-mine"}) || len(tr.stuck) != 0 ||
		!slices.Equal(tr.newClones, []string{"g-named-mine", "g-of-mine"}) {
		t.Fatalf("the row's truth: %s", tr)
	}
	// Its own unfinished records still count.
	now.restores["r-mine"] = tdRecord{ID: "r-mine", MachineID: mine, Stage: "restoring"}
	if tr := truthFor(mine, machine, before, now); !slices.Equal(tr.stuck, []string{"restore r-mine restoring"}) {
		t.Fatalf("its own unfinished restore: %v", tr.stuck)
	}
}

// The default width on a host like the owner's carries track D's four scenarios at once, and
// the runtime's 64 GiB rule narrows it on a fuller disk.
func TestTheFirecrackerWidthFitsTheHost(t *testing.T) {
	if n, why, err := fcWidth.width("", 16, 59<<30, 516<<30); err != nil || n != 4 {
		t.Fatalf("16 CPUs, 59 GiB, 516 GiB free: %d %q %v", n, why, err)
	}
	if n, why, _ := fcWidth.width("", 16, 59<<30, 100<<30); n != 1 || !strings.Contains(why, "64 GiB kept free") {
		t.Fatalf("100 GiB free: %d %q", n, why)
	}
	if n, why, _ := fcWidth.width("", 16, 8<<30, 516<<30); n != 1 || !strings.Contains(why, "memory") {
		t.Fatalf("8 GiB available: %d %q", n, why)
	}
	if n, _, _ := fcWidth.width("1", 16, 59<<30, 516<<30); n != 1 {
		t.Fatalf("SOMEWHERE_FIRECRACKER_KILL_PARALLEL=1 runs %d at once", n)
	}
}

// A fork killed at every boundary is keyed apart from the sample, so neither is carried over
// as the other; the other scenarios' keys do not change with it.
func TestAForkKilledAtEveryBoundaryIsKeyedApart(t *testing.T) {
	dir := t.TempDir()
	tested := killPassKey{Harness: "h", Gate: "g", CLI: "c", Runtime: "binary sha256 r"}
	planWith := func(every bool) killPlan[tdScenario] {
		return newKillPlan(fcTrackDGate, tdScenarios, func(s tdScenario) string { return s.name }, func(n string) killPassKey {
			key := tested
			if n == "fork" && every {
				key.Mode = tdForkEvery
			}
			return key
		}, dir, false)
	}
	sample := planWith(false)
	for _, p := range sample.scenarios {
		sample.keepPass(t, p, []killRow{{Scenario: p.name, Verdict: "pass"}}, "")
	}
	every := planWith(true)
	for _, p := range every.scenarios {
		if carried := p.resumed != nil; carried != (p.name != "fork") {
			t.Errorf("%s with the fork killed at every boundary: carried over %v (%s)", p.name, carried, p.why)
		}
	}
	if p := every.scenarios[3]; !strings.Contains(p.why, "tested another mode") {
		t.Fatalf("the fork's reason: %s", p.why)
	}
	for _, p := range planWith(false).scenarios {
		if p.resumed == nil {
			t.Errorf("%s did not carry over from the same key: %s", p.name, p.why)
		}
	}
	fresh := newKillPlan(fcTrackDGate, tdScenarios, func(s tdScenario) string { return s.name }, func(string) killPassKey { return tested }, dir, true)
	for _, p := range fresh.scenarios {
		if p.resumed != nil || !strings.Contains(p.why, "SOMEWHERE_FIRECRACKER_KILL_FRESH=1") {
			t.Errorf("a fresh run carried %s over: %s", p.name, p.why)
		}
	}
}

// A Firecracker record says which scenarios ran now and which were carried over, from which
// run and keyed by what, carries their notes, and keeps timings measured beside another gate
// out of the scorecard.
func TestAFirecrackerRecordSaysWhatRanNowAndWhatWasCarriedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "record.md")
	t.Setenv("SOMEWHERE_FIRECRACKER_TRACKD_RECORD", path)
	scorecardFile := filepath.Join(t.TempDir(), "scorecard.jsonl")
	t.Setenv("SOMEWHERE_SCORECARD", scorecardFile)
	plan := killPlan[tdScenario]{gate: fcTrackDGate, run: "20261116T230000Z", commit: "abc123", parallel: 1, why: "1 at once",
		beside: func() []string { return []string{"a gate on o6-test-broker"} }}
	for _, s := range tdScenarios {
		plan.scenarios = append(plan.scenarios, killPlanned[tdScenario]{name: s.name, scenario: s})
	}
	key := killPassKey{Scenario: "revert", Harness: strings.Repeat("a", 64), Gate: "g", CLI: strings.Repeat("c", 64), Runtime: "binary sha256 " + strings.Repeat("d", 64) + ", protocol 1, registry schema 72, registry r"}
	earlier := &killPass{Key: key, Run: "20261116T200000Z", Commit: "def456", Rows: []killRow{{Scenario: "revert", Death: "boundary 1 of 22", Verdict: "pass"}}, Notes: "Other machines' launch history: 3 rows before, 3 after, 0 new or changed, none under a request ID this run made."}
	results := []killResult{
		{started: true, complete: true, rows: []killRow{{Scenario: "checkpoint", Death: "boundary 1 of 8", Verdict: "pass", SettledMs: 900}}, notes: "Other machines' launch history: 3 rows before, 5 after, 2 new or changed, none under a request ID this run made."},
		{resumed: earlier, rows: earlier.Rows, notes: earlier.Notes},
		{started: true, complete: true, rows: []killRow{{Scenario: "retire", Death: "boundary 1 of 16", Verdict: "pass", SettledMs: 800}}},
		{started: true, complete: true, rows: []killRow{{Scenario: "fork", Death: "none: the dry run", Verdict: "pass", SettledMs: 700}}},
	}
	plan.record(t, results, nil)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, want := range []string{
		"| checkpoint | 1 | 0 | now |",
		"| revert | 1 | 0 | carried over from run 20261116T200000Z (commit def456",
		"4 kills, 0 failed: 3 run now, 1 carried over from earlier runs and not run now.",
		"Other live gates ran beside this one: a gate on o6-test-broker.",
		"revert, carried over from run 20261116T200000Z (commit def456, 0001-01-01T00:00:00Z), keyed by forged-harness aaaaaaaaaaaa; gate test binary g; forge CLI cccccccccccc; Firecracker runtime binary sha256 dddddddddddd, protocol 1, registry schema 72, registry r:",
		"| revert | boundary 1 of 22 |",
		"other live gates ran beside this one, and the limits hold for a gate alone",
		"checkpoint (run now): Other machines' launch history: 3 rows before, 5 after",
		"revert (carried over from run 20261116T200000Z): Other machines' launch history: 3 rows before, 3 after",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the record does not hold %q:\n%s", want, text)
		}
	}
	now := text[strings.Index(text, "The kills run now:"):strings.Index(text, "The kills carried over")]
	if strings.Contains(now, "boundary 1 of 22") {
		t.Fatalf("a carried-over row is listed as run now:\n%s", now)
	}
	if _, err := os.Stat(scorecardFile); err == nil {
		t.Fatal("timings measured beside another gate reached the scorecard")
	}
	plan.beside = func() []string { return nil }
	plan.record(t, results, nil)
	if _, err := os.Stat(scorecardFile); err != nil {
		t.Fatalf("timings measured alone did not reach the scorecard: %v", err)
	}
}
