package gates_test

// The runtime kills of O6, which the Linux host's owner sends with sudo while this gate
// waits (unit L3). The gate makes the disposable o6-test- machine, puts an Operation where the
// case needs it, prints exactly what to run, and waits on the marker files
// cli/scripts/o6-runtime-kills.sh writes. It never sends a signal itself. After each signal it
// judges from the runtime's own records, as the O6 kill gate does:
//
//   - runtime-kill: the runtime daemon dies while its VMs run. The test daemon died after the
//     runtime answered its start, so its lookup runs against the restarted runtime. The VM's
//     unit keeps its invocation ID, the restarted runtime holds the same attempt, and the
//     lookup finds the one launch under the request ID.
//   - runtime-pause: the runtime is stopped for thirty seconds with a start in flight. The
//     start ends with one launch and no restart counted (F32).
//   - vm-kill: the machine's VM unit is killed. The runtime observes it not running, and the
//     next start makes exactly one new launch.
//
// For every case no other machine's VM unit changes its invocation ID and no other machine's
// launch history changes under a request ID the run made.
//
// It runs only with SOMEWHERE_FIRECRACKER_LIVE=1, from make live-firecracker-runtime-kill.
// SOMEWHERE_FIRECRACKER_RUNTIME_KILL_DRY=1 waits ten seconds for each signal, expects none, and
// checks the setup, the waiting and the cleanup without any signal.

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// runtimeSnapshot is what the runtime and systemd show at one moment, read only.
type runtimeSnapshot struct {
	// RuntimePID is sw-machined.service's main process.
	RuntimePID string
	// State, Desired and Attempt are the runtime's observation of the gate's machine.
	State, Desired, Attempt string
	// Invocation is systemd's invocation ID of the machine's current VM unit.
	Invocation string
	// Launches are the gate's machine's launch attempts by ID, with their request IDs.
	Launches map[string]string
	// OtherUnits are the other machines' active VM units and their invocation IDs.
	OtherUnits map[string]string
}

func systemdValue(unit, property string) string {
	out, err := exec.Command("systemctl", "show", unit, "-p", property, "--value").Output() // #nosec G204 -- a unit name the runtime or the gate built.
	if err != nil {
		return "unread: " + err.Error()
	}
	return strings.TrimSpace(string(out))
}

// snapshot reads the runtime and systemd without changing anything.
func (d *fcDriver) snapshot() runtimeSnapshot {
	s := runtimeSnapshot{
		RuntimePID: systemdValue("sw-machined.service", "MainPID"),
		Launches:   map[string]string{},
		OtherUnits: map[string]string{},
	}
	if now, ok := d.observed(); ok {
		s.State, s.Desired, s.Attempt = now.State, now.Desired, now.AttemptID
		if now.AttemptID != "" {
			s.Invocation = systemdValue(fmt.Sprintf("forge-vm-%s-%s.service", d.id, now.AttemptID), "InvocationID")
		}
	}
	for _, a := range d.runtime.mine(d.t, d.id) {
		s.Launches[a.ID] = a.RequestID
	}
	out, err := exec.Command("systemctl", "list-units", "--no-legend", "--state=active", "forge-vm-*").Output()
	if err != nil {
		d.t.Fatalf("systemctl list-units: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.Contains(fields[0], d.id) {
			continue
		}
		s.OtherUnits[fields[0]] = systemdValue(fields[0], "InvocationID")
	}
	return s
}

// othersUnchanged names every other machine's VM unit that changed its invocation ID or
// stopped between two snapshots.
func othersUnchanged(before, after runtimeSnapshot) []string {
	var problems []string
	for unit, invocation := range before.OtherUnits {
		now, ok := after.OtherUnits[unit]
		switch {
		case !ok:
			problems = append(problems, unit+" is no longer active")
		case now != invocation:
			problems = append(problems, fmt.Sprintf("%s changed its invocation from %s to %s", unit, invocation, now))
		}
	}
	sort.Strings(problems)
	return problems
}

// newLaunches are the launches in after that before did not hold, and how many of them are
// under request.
func newLaunches(before, after runtimeSnapshot, request string) (int, int) {
	all, under := 0, 0
	for id, r := range after.Launches {
		if _, ok := before.Launches[id]; !ok {
			all++
			if r == request {
				under++
			}
		}
	}
	return all, under
}

// judgeRuntimeKill judges the runtime's death while the VM ran: before is read once the
// start's launch ran and the test daemon was dead, after once the lookup settled.
func judgeRuntimeKill(before, after runtimeSnapshot, op contract.Operation, request string) []string {
	var problems []string
	if after.RuntimePID == before.RuntimePID {
		problems = append(problems, "sw-machined's main process is still "+before.RuntimePID+": the runtime did not die")
	}
	if after.Invocation == "" || after.Invocation != before.Invocation {
		problems = append(problems, fmt.Sprintf("the VM unit's invocation went from %q to %q", before.Invocation, after.Invocation))
	}
	if after.Attempt != before.Attempt || after.State != "running" {
		problems = append(problems, fmt.Sprintf("the restarted runtime holds attempt %q %s, not %q running", after.Attempt, after.State, before.Attempt))
	}
	under := 0
	for _, r := range after.Launches {
		if r == request {
			under++
		}
	}
	if all, _ := newLaunches(before, after, request); all != 0 || under != 1 {
		problems = append(problems, fmt.Sprintf("%d launches under the request and %d new since the kill", under, all))
	}
	if op.State != contract.OperationStateSucceeded {
		problems = append(problems, "the start ended "+string(op.State))
	}
	return append(problems, othersUnchanged(before, after)...)
}

// judgeRuntimePause judges a start sent while the runtime was stopped.
func judgeRuntimePause(before, after runtimeSnapshot, op contract.Operation, request string) []string {
	var problems []string
	if all, under := newLaunches(before, after, request); all != 1 || under != 1 {
		problems = append(problems, fmt.Sprintf("%d new launches, %d under the request", all, under))
	}
	if op.State != contract.OperationStateSucceeded || op.Restarts != 0 {
		problems = append(problems, fmt.Sprintf("the start ended %s with %d restarts", op.State, op.Restarts))
	}
	if after.State != "running" {
		problems = append(problems, "the machine is "+after.State)
	}
	return append(problems, othersUnchanged(before, after)...)
}

// judgeVMKill judges a VM unit's death and the start after it: killed is read once the
// runtime observed the death, after once the start settled.
func judgeVMKill(before, killed, after runtimeSnapshot, op contract.Operation, request string) []string {
	var problems []string
	if killed.State == "running" && killed.Attempt == before.Attempt {
		problems = append(problems, "the runtime still observes the killed attempt running")
	}
	if all, under := newLaunches(killed, after, request); all != 1 || under != 1 {
		problems = append(problems, fmt.Sprintf("%d new launches after the kill, %d under the request", all, under))
	}
	if op.State != contract.OperationStateSucceeded || after.State != "running" {
		problems = append(problems, fmt.Sprintf("the start ended %s and the machine is %s", op.State, after.State))
	}
	return append(problems, othersUnchanged(before, after)...)
}

// runtimeKillWait is how long the gate waits for the owner's signal.
func runtimeKillWait(dry bool) time.Duration {
	if dry {
		return 10 * time.Second
	}
	if d, err := time.ParseDuration(os.Getenv("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_WAIT")); err == nil {
		return d
	}
	return 15 * time.Minute
}

// runtimeKillCase is one case of the gate. setup brings the machine to where the case needs
// it, and marker is the file the owner's script writes when it has acted. signalled judges
// the case once the marker came. after, when set, runs once the case is judged or recorded
// as not signalled, such as settling a start the case left in flight.
type runtimeKillCase struct {
	name, marker, when string
	// unit, when set, names the unit the owner's script acts on, known once setup has run.
	unit      func() string
	setup     func()
	signalled func() (outcome string, problems []string)
	after     func()
}

// runtimeKillRecord is the gate's record: a row per case, written however the run ends,
// with every wanted case that has no row marked not run and why.
type runtimeKillRecord struct {
	t      gateT
	dry    bool
	wanted []string
	rows   map[string]string
	order  []string
	// before are rows of the setup that come first, such as a failed adoption.
	before []string
}

func newRuntimeKillRecord(t gateT, dry bool, wanted []string) *runtimeKillRecord {
	return &runtimeKillRecord{t: t, dry: dry, wanted: wanted, rows: map[string]string{}}
}

func (r *runtimeKillRecord) add(caseName, outcome, verdict string) {
	r.rows[caseName] = fmt.Sprintf("| %s | %s | %s |", caseName, outcome, verdict)
	r.order = append(r.order, caseName)
}

// judged records a case with its problems, failing the test on any.
func (r *runtimeKillRecord) judged(caseName, outcome string, problems []string) {
	verdict := "pass"
	if len(problems) > 0 {
		verdict = "FAIL: " + strings.Join(problems, "; ")
		r.t.Errorf("%s: %s", caseName, verdict)
	}
	r.add(caseName, outcome, verdict)
}

// notSignalled records a case the owner never signalled. Outside a dry run that fails it:
// the case was not verified.
func (r *runtimeKillRecord) notSignalled(caseName, outcome string) {
	if r.dry {
		r.add(caseName, outcome+", as a dry run expects", "dry")
		return
	}
	r.judged(caseName, outcome, []string{"the owner's script never wrote its marker"})
}

// table is the record, the wanted cases without a row marked not run with why.
func (r *runtimeKillRecord) table(why string) string {
	rows := append([]string{}, r.before...)
	for _, c := range r.order {
		rows = append(rows, r.rows[c])
	}
	if why == "" {
		why = "the gate ended before it"
	}
	for _, c := range r.wanted {
		if _, ok := r.rows[c]; !ok {
			rows = append(rows, fmt.Sprintf("| %s | not run: %s | not run |", c, why))
		}
	}
	return "| Case | What the runtime and Forge show | Verdict |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n"
}

// write logs the record and writes it where path names, if anywhere.
func (r *runtimeKillRecord) write(path, why string) {
	table := r.table(why)
	r.t.Logf("the runtime kills:\n%s", table)
	if path == "" {
		return
	}
	if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
		r.t.Errorf("write the record: %v", err)
	}
}

// runRuntimeKills runs each case in turn: its setup, the owner's instruction, the wait for
// its marker, then its verdict. A stop ends the test at once, so the cleanups write the
// record and remove the machine. The skip marker records the case waited on and every one
// after it as not signalled, without their setup, and the gate goes on to its teardown.
func runRuntimeKills(s *liveStop, rec *runtimeKillRecord, cases []runtimeKillCase, marker string, wait time.Duration, instruct func(c runtimeKillCase)) {
	skipped := false
	for _, c := range cases {
		s.check()
		if skipped {
			rec.notSignalled(c.name, "not signalled: the skip marker was written before this case")
			continue
		}
		c.setup()
		s.check()
		instruct(c)
		switch s.wait(marker, c.marker, wait) {
		case markerStopped:
			s.check()
		case markerSkipped:
			skipped = true
			rec.notSignalled(c.name, "not signalled: the skip marker was written while the gate waited")
		case markerTimedOut:
			rec.notSignalled(c.name, "no signal within "+wait.String())
		case markerCame:
			outcome, problems := c.signalled()
			rec.judged(c.name, outcome, problems)
		}
		if c.after != nil {
			c.after()
		}
	}
}

// awaitRuntime waits for the runtime to answer its status again after a signal.
func (d *fcDriver) awaitRuntime(within time.Duration) bool {
	return wait.ForEvery(within, 2*time.Second, func() bool {
		out, err := exec.Command("curl", "-fsS", "--max-time", "5", "--unix-socket", o6Socket,
			"-H", "X-Sw-Runtime-Protocol: 1", "http://sw-machined/v1/status").Output()
		return err == nil && strings.Contains(string(out), `"protocol":1`)
	})
}

// ask prints the owner's instruction where a person watching the run sees it at once, with
// how to end the waits when nobody will run it.
func ask(out io.Writer, script, marker string, c runtimeKillCase) {
	command := fmt.Sprintf("sudo %s %s --marker %s", script, c.name, marker)
	if c.unit != nil {
		command += " " + c.unit()
	}
	_, _ = fmt.Fprintf(out, "\n==== O6 runtime kill: %s ====\nRun now, in another terminal, %s:\n\n    %s\n\nThe gate waits for %s/%s. If nobody will run it, end the waits with\n\n    touch %s/%s\n\nand the gate records this case and the ones after it as not signalled, then removes %s.\n\n",
		c.name, c.when, command, marker, c.marker, marker, skipMarker, o6Machine)
}

func TestTheFirecrackerRuntimeSurvivesItsOwnersKills(t *testing.T) {
	if os.Getenv("SOMEWHERE_FIRECRACKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_FIRECRACKER_LIVE=1 runs the runtime kill gate against this host's Firecracker runtime")
	}
	dry := os.Getenv("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_DRY") == "1"
	signalWithin := runtimeKillWait(dry)
	stop := startLiveStop(t)
	// The runtime-kill gate kills the runtime every other gate's machines run on: it holds the
	// Firecracker gates' lock exclusively, so it waits for them all and they wait for it.
	lockFirecrackerRuntime(t)
	lockFirecrackerMachine(t, o6Machine)
	script, err := filepath.Abs("../../scripts/o6-runtime-kills.sh")
	if err != nil {
		t.Fatal(err)
	}
	marker, err := os.MkdirTemp("", "o6-runtime-kills-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(marker, 0o755); err != nil { // #nosec G302 -- root's script writes its markers here.
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(marker) })
	only := os.Getenv("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_ONLY")
	var wanted []string
	for _, c := range []string{"runtime-kill", "runtime-pause", "vm-kill"} {
		if only == "" || strings.Contains(","+only+",", ","+c+",") {
			wanted = append(wanted, c)
		}
	}
	rec := newRuntimeKillRecord(t, dry, wanted)
	r := newRuntime()
	r.make(t, o6Machine)
	made, _ := r.observed(t, o6Machine)
	stop.own(o6Machine+" on the Firecracker runtime", func() bool { return r.remove(t, o6Machine) })
	h := gates.Start(t, gates.Options{Config: o6Config, Files: map[string]string{worldFile: "{}"}})
	d := &fcDriver{
		killDriver: &killDriver{t: t, h: h, schemas: map[string]string{}, stop: stop},
		runtime:    r, machine: o6Machine, id: made.Machine.ID,
	}
	// The record is written however the run ends, with any failed setup's row, and with
	// every case the run did not reach marked not run. It runs before the machine's removal.
	t.Cleanup(func() {
		for _, r := range d.rows {
			rec.before = append(rec.before, fmt.Sprintf("| %s %s | %s, runtime %s | %s |", r.Scenario, r.Death, r.Outcome, r.Engine, r.Verdict))
		}
		if lines := d.runtime.reads.take(); len(lines) > 0 {
			rec.before = append(rec.before, fmt.Sprintf("| runtime reads retried in this run | %s | note |", strings.Join(lines, " / ")))
		}
		rec.write(os.Getenv("SOMEWHERE_FIRECRACKER_RUNTIME_KILL_RECORD"), stop.reason())
	})
	d.adopt()

	var cases []runtimeKillCase
	for _, name := range wanted {
		switch name {
		case "runtime-kill":
			// The runtime dies while its VM runs, with a start's lookup to come.
			var id string
			var before runtimeSnapshot
			cases = append(cases, runtimeKillCase{
				name: name, marker: "runtime-kill.done", when: "while " + o6Machine + " runs",
				setup: func() {
					d.bring("stopped", "setup-runtime-kill")
					d.restart(map[string]any{"die": map[string]any{"at": "answer", "capability": "machine.start.v1"}})
					id, _ = d.send("runtime-kill-start", "machine.start.v1", d.argument())
					if _, err := d.h.Wait(3 * time.Minute); err != nil {
						t.Fatalf("the test daemon did not die after the runtime answered the start: %v", err)
					}
					before = d.snapshot()
				},
				signalled: func() (string, []string) {
					if !d.awaitRuntime(2 * time.Minute) {
						return "the runtime did not answer within two minutes of its kill", []string{"the runtime is down"}
					}
					d.restart(map[string]any{})
					op := d.settle(d.mustSend("runtime-kill-start", "machine.start.v1", d.argument()))
					after := d.snapshot()
					return fmt.Sprintf("start %s, journal %s, runtime pid %s to %s, unit invocation %s to %s", op.State, d.journalOf(op), before.RuntimePID, after.RuntimePID, before.Invocation, after.Invocation),
						judgeRuntimeKill(before, after, op, startRequestID(id))
				},
				// With no signal the recovered start runs on; it settles before the next case.
				after: func() {
					d.restart(map[string]any{})
					d.settle(id)
				},
			})
		case "runtime-pause":
			// The runtime is stopped for thirty seconds with a start in flight.
			var before runtimeSnapshot
			cases = append(cases, runtimeKillCase{
				name: name, marker: "runtime-pause.stopped", when: "now; the gate sends a start as soon as the runtime is stopped",
				setup: func() {
					d.bring("stopped", "setup-runtime-pause")
					before = d.snapshot()
				},
				signalled: func() (string, []string) {
					id, err := d.send("runtime-pause-start", "machine.start.v1", d.argument())
					if err != nil {
						t.Fatalf("the start: %v", err)
					}
					stop.wait(marker, "runtime-pause.done", time.Minute)
					d.awaitRuntime(2 * time.Minute)
					op := d.settle(id)
					after := d.snapshot()
					return fmt.Sprintf("start %s with %d restarts, journal %s", op.State, op.Restarts, d.journalOf(op)),
						judgeRuntimePause(before, after, op, startRequestID(id))
				},
			})
		case "vm-kill":
			// The machine's VM unit dies.
			var before runtimeSnapshot
			c := runtimeKillCase{name: name, marker: "vm-kill.done", when: "now"}
			c.setup = func() {
				d.bring("running", "setup-vm-kill")
				before = d.snapshot()
			}
			c.unit = func() string { return fmt.Sprintf("forge-vm-%s-%s.service", d.id, before.Attempt) }
			c.signalled = func() (string, []string) {
				var killed runtimeSnapshot
				_ = wait.ForEvery(time.Minute, 2*time.Second, func() bool {
					killed = d.snapshot()
					return killed.State != "running"
				})
				id, err := d.send("vm-kill-start", "machine.start.v1", d.argument())
				if err != nil {
					t.Fatalf("the start: %v", err)
				}
				op := d.settle(id)
				after := d.snapshot()
				return fmt.Sprintf("observed %s/%s after the kill, start %s", killed.State, killed.Desired, op.State),
					judgeVMKill(before, killed, after, op, startRequestID(id))
			}
			cases = append(cases, c)
		}
	}
	runRuntimeKills(stop, rec, cases, marker, signalWithin, func(c runtimeKillCase) { ask(os.Stderr, script, marker, c) })
	d.bring("stopped", "teardown")
}
