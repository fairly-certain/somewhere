package drill

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// The samples are launchctl's output on the owner's Mac (macOS 27.0.1, 10 November 2026),
// reduced: two made-up labels and a neutral home. The real disabled list did not name the
// daemon's agent.
func sample(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("../../../daemon/swd/testdata/launchd/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestLaunchctlsOutputReadsAsAMacPrintsIt(t *testing.T) {
	l := ParsePrint(sample(t, "print.txt"))
	if l.Agent != Running || l.State != "running" || l.Runs != 2 || l.Pid != 6072 || l.Reason != "ipc (socket)" {
		t.Fatalf("print: %+v", l)
	}
	disabled := sample(t, "print-disabled.txt")
	if ParseDisabled(disabled, Label) {
		t.Fatal("an agent the list does not name is not disabled")
	}
	if !ParseDisabled(disabled, "org.example.agent") || ParseDisabled(disabled, "com.example.helper") {
		t.Fatal("the made-up labels read wrong")
	}
	listed := strings.Replace(disabled, "\t}\n", "\t\t\""+Label+"\" => disabled\n\t}\n", 1)
	if !ParseDisabled(listed, Label) {
		t.Fatal("a disabled agent reads enabled")
	}
	waiting := ParsePrint(strings.Replace(sample(t, "print.txt"), "state = running", "state = not running", 1))
	if waiting.Agent != Loaded {
		t.Fatalf("a loaded agent that does not run: %+v", waiting)
	}
}

// The installed agent of the sample Mac: its plist under /Users/person names the socket,
// and launchctl's print says where the running job logs.
func installed(t *testing.T) Launchd {
	t.Helper()
	l := ParsePrint(sample(t, "print.txt"))
	l.Installed, l.Socket = true, PlistSocket(sample(t, "dev.fairlycertain.somewhere.swd.plist"))
	return l
}

const (
	macSocket = "/Users/person/.local/state/somewhere/sw-api.sock"
	macLog    = "/Users/person/.local/state/somewhere/swd.log"
)

func TestTheAgentIsThisDaemonsJobOnlyWhenItServesItsSocketAndLog(t *testing.T) {
	l := installed(t)
	if l.Socket != macSocket || l.Log != macLog {
		t.Fatalf("the plist names %q and the print %q", l.Socket, l.Log)
	}
	if serves, why := l.Serves(macSocket, macLog); !serves {
		t.Fatalf("the installed daemon: %s", why)
	}
	// A harness in a temporary home on the same Mac, as the gate runs: launchctl answers for
	// the person's agent, pid 6072, which is not the daemon the drill reads.
	harness := Launchd{Agent: l.Agent, State: l.State, Runs: l.Runs, Pid: l.Pid, Reason: l.Reason, Log: l.Log}
	o := Observation{
		After: Snapshot{
			Socket:    "/tmp/fg123/.local/state/somewhere/sw-api.sock",
			Daemon:    Identity{Log: "/tmp/fg123/.local/state/somewhere/swd.log"},
			Launchd:   &harness,
			Readiness: []Step{{Step: "service boundary", Holds: false, Detail: "The launchd agent is not installed: No such file or directory (os error 2)."}},
		},
		Unconnected: &harness,
	}
	rows := launchdRows(o)
	if len(rows) != 3 {
		t.Fatalf("%+v", rows)
	}
	for _, r := range rows {
		if r.Verdict != NotJudged || !strings.Contains(r.Detail, "this daemon is not the service's job") {
			t.Fatalf("a row judged launchd for another daemon: %+v", r)
		}
	}
	// The same plist present but naming another socket, or a job logging elsewhere.
	other := installed(t)
	if serves, _ := other.Serves("/tmp/fg123/.local/state/somewhere/sw-api.sock", macLog); serves {
		t.Fatal("another socket served")
	}
	if serves, _ := other.Serves(macSocket, "/tmp/fg123/swd.log"); serves {
		t.Fatal("a job logging elsewhere served")
	}
	var none *Launchd
	if serves, why := none.Serves(macSocket, macLog); serves || why != "no launchd on this host" {
		t.Fatalf("no launchd: %v %s", serves, why)
	}
}

func TestReadinessIsJudgedAgainstLaunchd(t *testing.T) {
	l := installed(t)
	o := Observation{After: Snapshot{Socket: macSocket, Daemon: Identity{Log: macLog}, Launchd: &l, Readiness: []Step{{Step: "service boundary", Holds: true, Detail: "The launchd agent starts forged at login and runs it until logout."}}}}
	o.Unconnected = &l
	rows := launchdRows(o)
	if !Passed(rows) || len(rows) != 3 {
		t.Fatalf("an accurate step: %+v", rows)
	}
	loaded := installed(t)
	loaded.Agent = Loaded
	o.Unconnected = &loaded
	if Passed(launchdRows(o)) {
		t.Fatal("an agent the drill's own connection started passed as started at login")
	}
	o.Unconnected = &l
	o.After.Readiness[0].Holds = false
	if Passed(launchdRows(o)) {
		t.Fatal("a step that says not ready while launchd runs the agent passed")
	}
	l.Disabled = true
	o.After.Readiness[0].Holds = true
	if Passed(launchdRows(o)) {
		t.Fatal("a disabled agent passed")
	}
}

func TestTheDaemonsLogLinesReadAsEvents(t *testing.T) {
	log := ParseLog("2026-11-11T10:00:01.2Z  INFO forge_core::driver: daemon.woke: the wall clock ran ahead of the process; due wakes fire once and effect timeouts move by the span seconds=3600\n" +
		"2026-11-11T10:00:01.3Z  INFO forge_core::driver: daemon.overdue: the wakes that fell due fire once wakes=9 latest_seconds=3582\nunrelated line\n")
	if len(log) != 2 || log[0].Event != "daemon.woke" || log[0].Fields["seconds"] != "3600" || log[1].Fields["latest_seconds"] != "3582" {
		t.Fatalf("%+v", log)
	}
	if span, ok := woke(log); !ok || span != time.Hour {
		t.Fatalf("woke %s %v", span, ok)
	}
}

func TestTheCasesAndHowLongToStayAway(t *testing.T) {
	for _, name := range []string{"sleep", "logout", "restart"} {
		if _, err := ParseCase(name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ParseCase("reboot"); err == nil {
		t.Fatal("an unknown case parsed")
	}
	now := time.Date(2026, 11, 11, 9, 0, 0, 0, time.UTC)
	next := now.Add(5 * time.Minute)
	s := Snapshot{Case: Sleep, DaemonNow: now, Reads: []Read{{Mine: true, Interval: 300, NextAt: &next}}}
	if AwayFor(s) != 10*time.Minute {
		t.Fatalf("away for %s", AwayFor(s))
	}
	later := now.Add(15 * time.Minute)
	s.Reads[0].NextAt = &later
	if AwayFor(s) != 17*time.Minute {
		t.Fatalf("away for %s", AwayFor(s))
	}
	if !strings.Contains(Instructions(Snapshot{Case: Logout}), "login to logout") {
		t.Fatal("the logout case does not name the boundary")
	}
}

// napped is a sleep in two naps on the host's clock, as a Mac on mains power sleeps: a read
// every 60 s falls due in each nap and runs on each return. After the second nap its run
// begins lateBy late and its effect takes took.
func napped(lateBy, took time.Duration, runsAfter int64) Observation {
	t0 := time.Date(2026, 11, 12, 1, 0, 0, 0, time.UTC)
	at := func(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }
	due := at(30)
	read := Read{ID: "op_r", Key: "schedule-x", State: "waiting", Interval: 60, NextAt: &due, Runs: 10}
	after := read
	after.Runs = runsAfter
	begins := 200.3 + lateBy.Seconds()
	second := begins + took.Seconds()
	entry := func(seq int64, kind, intent string, s float64) Entry {
		return Entry{Epoch: 3, Seq: seq, Kind: kind, Intent: intent, Operation: "op_r", At: at(s)}
	}
	woke := func(s float64, seconds string) LogLine {
		return LogLine{At: at(s), Event: "daemon.woke", Fields: map[string]string{"seconds": seconds}}
	}
	id := Identity{ID: "dmn_A", Epoch: 3}
	return Observation{
		Before: Snapshot{Case: Sleep, Taken: t0, DaemonNow: t0, Daemon: id, Reads: []Read{read}},
		After:  Snapshot{Case: Sleep, Taken: at(second + 30), DaemonNow: at(second + 30), Awake: time.Duration((second + 30 - 140) * float64(time.Second)), Daemon: id, Reads: []Read{after}},
		Journal: []Entry{
			entry(1, "effect_begun", "", 80.2), entry(2, "result", "", 80.2), entry(3, "admitted", "next-read", 140.2),
			entry(4, "effect_begun", "", begins), entry(5, "result", "", second), entry(6, "admitted", "next-read", second+60),
		},
		Log: []LogLine{woke(80, "60"), woke(200, "80")},
	}
}

func row(t *testing.T, rows []Row, check string) Row {
	t.Helper()
	for _, r := range rows {
		if strings.HasPrefix(r.Check, check) {
			return r
		}
	}
	t.Fatalf("no row %q in:\n%s", check, Table(rows))
	return Row{}
}

func TestASleepInSeveralNapsIsJudgedNapByNap(t *testing.T) {
	rows := Judge(napped(0, 0, 12))
	for _, check := range []string{"daemon.woke logged the sleep", "the host slept as long", "the reads' journals were read whole", "ran once on return: schedule-x", "a read fell due while away"} {
		if r := row(t, rows, check); r.Verdict != Pass {
			t.Fatalf("%s: %s %s\n%s", check, r.Verdict, r.Detail, Table(rows))
		}
	}
	if r := row(t, rows, "daemon.woke logged the sleep"); !strings.Contains(r.Detail, "2m20s asleep in 2 naps") {
		t.Fatalf("the sleep is not named as two naps: %s", r.Detail)
	}
	if r := row(t, rows, "ran once on return: schedule-x"); !strings.Contains(r.Detail, "due in 2 of 2 naps") {
		t.Fatalf("the read is not judged in both naps: %s", r.Detail)
	}
}

func TestAReadLateAfterOneNapFailsAndNamesTheNap(t *testing.T) {
	r := row(t, Judge(napped(2*time.Minute, 0, 12)), "ran once on return: schedule-x")
	if r.Verdict != Fail || !strings.Contains(r.Detail, "nap 2 of 2") || !strings.Contains(r.Detail, "one interval late") {
		t.Fatalf("a read two minutes late after the second nap: %s %s", r.Verdict, r.Detail)
	}
}

// The log's compaction keeps a recurring read's newest run. One between the halves deletes
// the runs the drill judges, and the first run it still holds then looks minutes late: the
// Mac's first live sleep case on 12 November 2026 read that way.
func TestACompactedJournalIsNotJudged(t *testing.T) {
	rows := Judge(napped(0, 0, 31))
	if r := row(t, rows, "the reads' journals were read whole"); r.Verdict != Fail || !strings.Contains(r.Detail, "schedule-x holds 2 of 21 runs") {
		t.Fatalf("a journal with 19 runs deleted: %s %s", r.Verdict, r.Detail)
	}
	if r := row(t, rows, "ran once on return"); r.Verdict != NotJudged {
		t.Fatalf("reads were judged on a journal that is not whole: %s %s", r.Verdict, r.Detail)
	}
}

// A read is on time when the daemon begins it on the return, however long its effect takes:
// on the Mac the accounts check began at the wake and took 31 s.
func TestASlowEffectThatBeganOnTheReturnIsOnTime(t *testing.T) {
	r := row(t, Judge(napped(0, 45*time.Second, 12)), "ran once on return: schedule-x")
	if r.Verdict != Pass {
		t.Fatalf("an effect that began on the return and took 45 s: %s %s", r.Verdict, r.Detail)
	}
}

// The step that meets a wake stamps its entries a moment before the log line that names it.
func TestTheRunOnTheReturnIsNotTakenForOneDuringTheNap(t *testing.T) {
	o := napped(0, 0, 12)
	for i := range o.Journal {
		if o.Journal[i].Seq <= 2 {
			o.Journal[i].At = o.Log[0].At.Add(-2 * time.Millisecond)
		}
	}
	if r := row(t, Judge(o), "ran once on return: schedule-x"); r.Verdict != Pass {
		t.Fatalf("a run stamped 2 ms before the wake's log line: %s %s", r.Verdict, r.Detail)
	}
}

// After a stop the overdue compaction runs on the return and deletes the runs made before
// the stop. That is not a hole in what the drill judges. A compaction between the runs on
// the return and the after half is.
func TestAfterAStopOnlyALaterCompactionBreaksTheJournal(t *testing.T) {
	t0 := time.Date(2026, 11, 12, 9, 0, 0, 0, time.UTC)
	away := Away{From: t0, To: t0.Add(12 * time.Minute), Span: 12 * time.Minute, Found: true}
	beat := Read{ID: "op_h", Key: "heartbeat", Interval: 15, Runs: 100}
	compaction := Read{ID: "op_c", Key: "compaction", Capability: CompactCapability, Interval: 600, Runs: 9}
	beatAfter := beat
	beatAfter.Runs = 112 // six runs before the stop, deleted by the return's compaction, and six since
	o := Observation{
		Before: Snapshot{Case: Logout, Reads: []Read{beat, compaction}},
		After:  Snapshot{Case: Logout, Reads: []Read{beatAfter, compaction}},
		Journal: []Entry{
			{Seq: 1, Kind: "result", Operation: "op_c", At: away.To.Add(time.Second)},
			{Seq: 2, Kind: "result", Operation: "op_h", At: away.To.Add(time.Second)},
		},
	}
	if missing := Unread(o, away); len(missing) != 0 {
		t.Fatalf("the return's own compaction was taken for a hole: %v", missing)
	}
	o.Journal = append(o.Journal, Entry{Seq: 3, Kind: "result", Operation: "op_c", At: away.To.Add(4 * time.Minute)})
	if missing := Unread(o, away); len(missing) != 1 || !strings.Contains(missing[0], "4m0s after the return") {
		t.Fatalf("a compaction four minutes after the return: %v", missing)
	}
}

// The idle sweep is triggered by the inventory read's settlement. On the Mac's login of 12
// November 2026 it ran for its overdue wake and, four seconds later, for the start's
// inventory read. A run a trigger made is not the wake firing twice. A second run of the
// wake's own is.
func TestARunATriggerMadeIsNotASecondRunOfTheWake(t *testing.T) {
	o := napped(0, 0, 13)
	last := o.Journal[len(o.Journal)-1]
	at := o.Journal[len(o.Journal)-2].At.Add(4 * time.Second)
	more := func(seq int64, kind, intent string, at time.Time) Entry {
		return Entry{Epoch: 3, Seq: seq, Kind: kind, Intent: intent, Operation: "op_r", At: at}
	}
	run := []Entry{more(7, "admitted", "trigger", at), more(8, "effect_begun", "", at), more(9, "result", "", at), more(10, "admitted", "next-read", at.Add(60*time.Second))}
	o.Journal = append(o.Journal, run...)
	if r := row(t, Judge(o), "ran once on return: schedule-x"); r.Verdict != Pass {
		t.Fatalf("a triggered run four seconds after the wake's own: %s %s", r.Verdict, r.Detail)
	}
	o.Journal[len(o.Journal)-4].Intent = "event"
	if r := row(t, Judge(o), "ran once on return: schedule-x"); r.Verdict != Fail || !strings.Contains(r.Detail, "ran 2 times") {
		t.Fatalf("a second run of the wake's own, at %s after %s: %s %s", at, last.At, r.Verdict, r.Detail)
	}
}

// The three observations the drill saved on the owner's Mac on 12 November 2026, against the
// installed daemon of 220659ce: a forced sleep in three naps, a logout of 26m51s and a restart
// of 16m7s. Each is a daemon that recovered its due work once, and each taught the judge
// something a harness had not: naps, a slow effect, the wake's own run, a triggered run.
func TestTheMacsThreeLiveCasesJudgeAsPasses(t *testing.T) {
	for _, name := range []string{"mac-sleep-2026-11-12.json", "mac-logout-2026-11-12.json", "mac-restart-2026-11-12.json"} {
		var o Observation
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &o); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rows := Judge(o)
		if !Passed(rows) {
			t.Fatalf("%s:\n%s", name, Table(rows))
		}
		due := 0
		for _, r := range rows {
			if strings.HasPrefix(r.Check, "ran once on return: ") && r.Verdict == Pass {
				due++
			}
		}
		if due < 6 {
			t.Fatalf("%s: only %d reads were judged on the return:\n%s", name, due, Table(rows))
		}
	}
}
