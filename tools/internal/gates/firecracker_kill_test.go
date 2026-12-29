package gates_test

// The live kill gate on the Firecracker kind (ownership-and-reconciliation.md, O6): a real
// forged-harness with one firecracker instance in its own home starts and stops a disposable
// machine on this host's runtime, and dies by SIGKILL at every journal boundary of each
// Operation, once between the provider's answer and its receipt, once after the runtime
// answered the start or stop request, and once while that request is still in flight. Each
// death is followed by a plain start and the same key sent again. One run more loses the
// runtime's answer at the socket with the process alive.
//
// The verdict is read from the runtime's side as well as Forge's: the machine's launch
// history (GET /v1/launches/page?machine=ID where the runtime lists machine-launch-history,
// or else the whole history, filtered here), the runtime's observation of the machine, and
// systemd's own view of each launch's unit (systemctl show, read only). A start makes at most one launch attempt,
// exactly one under its request ID when it succeeds; a stop makes none. No other machine's
// launch history changes under a request ID this run made.
//
// It runs only with SOMEWHERE_FIRECRACKER_LIVE=1, from make live-firecracker-kill. Each
// scenario, start and stop, has a machine of its own, o6-test-kill-start and o6-test-kill-stop,
// made through the installed forge CLI's machine stage (a clone of the published application
// base, started, with no provisioning), adopted into the scenario's own test daemon, and
// deleted through the same CLI at the scenario's end, so the two scenarios run at once
// (firecracker_run_test.go). Every write it sends names a machine with the o6-test- prefix,
// and the driver refuses any other name. The test daemon is given no forge executable, so its
// inventory reads never run a command in any guest.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

const (
	o6Prefix   = "o6-test-"
	o6Machine  = o6Prefix + "kill"
	o6Instance = o6Prefix + "firecracker"
	o6Socket   = "/run/sw-machined/api.sock"
	o6Memory   = 2048
	// How long a request is in flight before the in-flight death: within a cold boot.
	inFlightMs = 1500
)

const o6Config = `fleet:
  local_name: gate
instances:
  - id: ` + o6Instance + `
    kind: firecracker
    configuration:
      socket: ` + o6Socket + `
`

// ours refuses any machine the gate did not make: it never writes to a name without the
// o6-test- prefix.
func ours(t *testing.T, machine string) {
	t.Helper()
	name := machine
	if _, after, found := strings.Cut(machine, "/"); found {
		name = after
	}
	if !strings.HasPrefix(name, o6Prefix) {
		t.Fatalf("the Firecracker gate refuses %q: it touches only machines named %s...", machine, o6Prefix)
	}
}

// fcRuntime reads sw-machined over its socket. It only ever sends GET
// (firecracker_reads_test.go).
type fcRuntime struct {
	client  *http.Client
	history *historyMode
	observe *filterMode
	// reads logs the reads retried; bound is how a read is retried, runtimeReadBound when
	// zero. now and wait override real time and retry backoff in unit tests.
	reads *readLog
	bound readBound
	now   func() time.Time
	wait  func(context.Context, time.Duration) error
}

// historyMode is whether the runtime serves one machine's launch history, read once a run.
type historyMode struct {
	once     sync.Once
	filtered bool
}

// machineHistoryCapability is the runtime's one-machine launch history
// (docs/runtime/execution/launch-history.md).
const machineHistoryCapability = "machine-launch-history"

func newRuntime() fcRuntime {
	return fcRuntime{client: &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", o6Socket)
		}},
	}, history: &historyMode{}, observe: &filterMode{}, reads: &readLog{}}
}

// launchAttempt is one row of the runtime's launch history, with the row as it came.
type launchAttempt struct {
	ID        string `json:"id"`
	MachineID string `json:"machine_id"`
	RequestID string `json:"request_id"`
	Stage     string `json:"stage"`
	Desired   string `json:"desired"`
	raw       string
}

// launches is the runtime's whole launch history, page by page.
func (r fcRuntime) launches(t *testing.T) []launchAttempt {
	t.Helper()
	return r.pages(t, "")
}

// mine is the launch history of the machine id alone. A runtime that lists
// machine-launch-history filters it; on one that does not, the whole history is read and
// filtered here, so the rows are the same either way.
func (r fcRuntime) mine(t *testing.T, id string) []launchAttempt {
	t.Helper()
	r.history.once.Do(func() {
		var status struct {
			Capabilities []string `json:"capabilities"`
		}
		r.get(t, "/v1/status", &status)
		r.history.filtered = slices.Contains(status.Capabilities, machineHistoryCapability)
		if r.history.filtered {
			t.Logf("the runtime lists %s: each kill reads its own machine's launch history", machineHistoryCapability)
		} else {
			t.Logf("the runtime lists no %s: each kill reads the whole launch history and keeps its own machine's rows", machineHistoryCapability)
		}
	})
	if !r.history.filtered {
		var out []launchAttempt
		for _, a := range r.launches(t) {
			if a.MachineID == id {
				out = append(out, a)
			}
		}
		return out
	}
	out := r.pages(t, "&machine="+url.QueryEscape(id))
	for _, a := range out {
		if a.MachineID != id {
			t.Fatalf("the runtime's history of machine %s holds launch %s of machine %s", id, a.ID, a.MachineID)
		}
	}
	return out
}

// pages reads the launch history page by page, with filter after each page's cursor.
func (r fcRuntime) pages(t *testing.T, filter string) []launchAttempt {
	t.Helper()
	var out []launchAttempt
	path := "/v1/launches/page?cursor=" + filter
	for {
		var page struct {
			Attempts []json.RawMessage `json:"attempts"`
			Next     string            `json:"next"`
		}
		r.get(t, path, &page)
		for _, raw := range page.Attempts {
			var a launchAttempt
			if err := json.Unmarshal(raw, &a); err != nil {
				t.Fatal(err)
			}
			a.raw = string(raw)
			out = append(out, a)
		}
		if page.Next == "" || len(page.Attempts) == 0 {
			return out
		}
		path = "/v1/launches/page?cursor=" + url.QueryEscape(page.Next) + filter
	}
}

// machineObservation is the runtime's observation of one machine.
type machineObservation struct {
	Machine struct {
		ID   string `json:"id"`
		Spec struct {
			Name string `json:"name"`
		} `json:"spec"`
	} `json:"machine"`
	State      string          `json:"state"`
	Desired    string          `json:"desired"`
	AttemptID  string          `json:"attempt_id"`
	Retirement json.RawMessage `json:"retirement"`
}

// observed is the runtime's live observation of the machine named name, if it has one. It
// reads every machine, as only a name is known; a scenario's rows read their own machine by
// its ID (observedID).
func (r fcRuntime) observed(t *testing.T, name string) (machineObservation, bool) {
	t.Helper()
	var all struct {
		Machines []machineObservation `json:"machines"`
	}
	r.get(t, "/v1/observations", &all)
	for _, m := range all.Machines {
		if m.Machine.Spec.Name == name && (len(m.Retirement) == 0 || string(m.Retirement) == "null") && m.State != "destroyed" {
			return m, true
		}
	}
	return machineObservation{}, false
}

// unit is systemd's view of one launch's transient unit, read only.
func unit(machine, attempt string) string {
	if attempt == "" {
		return "no attempt"
	}
	name := fmt.Sprintf("forge-vm-%s-%s.service", machine, attempt)
	out, err := exec.Command("systemctl", "show", name, "-p", "LoadState", "-p", "ActiveState", "-p", "SubState").Output() // #nosec G204 -- a unit name built from two runtime IDs.
	if err != nil {
		return "systemctl: " + err.Error()
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			fields[k] = v
		}
	}
	return fields["LoadState"] + "/" + fields["ActiveState"] + "/" + fields["SubState"]
}

// liveUnits counts the machine's units systemd holds active, read only.
func liveUnits(t *testing.T, machine string) int {
	t.Helper()
	out, err := exec.Command("systemctl", "list-units", "--no-legend", "--state=active", "forge-vm-"+machine+"-*").Output() // #nosec G204 -- a pattern built from a runtime ID.
	if err != nil {
		t.Fatalf("systemctl list-units: %v", err)
	}
	return len(strings.Fields(strings.TrimSpace(string(out)))) / 5
}

// startRequestID is the runtime request ID the Firecracker kind derives for an Operation: its
// attempt is always restart zero.
func startRequestID(operation string) string {
	digest := sha256.Sum256([]byte("forge-provider-firecracker:" + operation + ":0"))
	return hex.EncodeToString(digest[:16])
}

// forgeCLI runs the installed forge, the supported way to make and delete the machine.
func forgeCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	path := os.Getenv("SOMEWHERE_FIRECRACKER_CLI")
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".local", "bin", "forge")
	}
	command := exec.Command(path, args...) // #nosec G204 -- the installed forge with the gate's fixed arguments.
	command.Stdin = strings.NewReader(stdin)
	ownGroup(command)
	out, err := command.CombinedOutput()
	return string(out), err
}

// runtimeCLI runs the installed sw-machined binary that owns Firecracker host runtime
// subcommands (stop, destroy, exec).
func runtimeCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	path := os.Getenv("SOMEWHERE_MACHINED_CLI")
	if path == "" {
		if fcPath := os.Getenv("SOMEWHERE_FIRECRACKER_CLI"); fcPath != "" {
			sibling := filepath.Join(filepath.Dir(fcPath), "sw-machined")
			if _, err := os.Stat(sibling); err == nil {
				path = sibling
			}
		}
	}
	if path == "" {
		home, _ := os.UserHomeDir()
		candidate := filepath.Join(home, ".local", "bin", "sw-machined")
		if _, err := os.Stat(candidate); err == nil {
			path = candidate
		} else if found, lookErr := exec.LookPath("sw-machined"); lookErr == nil {
			path = found
		} else {
			path = candidate
		}
	}
	command := exec.Command(path, args...) // #nosec G204 -- the installed sw-machined with the gate's fixed arguments.
	command.Stdin = strings.NewReader(stdin)
	ownGroup(command)
	out, err := command.CombinedOutput()
	return string(out), err
}

// ownGroup runs command in a process group of its own, so a Ctrl-C in the gate's terminal,
// which the terminal sends to its whole foreground group, reaches the gate, which cleans up,
// and not a delete the cleanup is running.
func ownGroup(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// make makes the machine when the runtime does not hold it: the machine stage alone, which
// clones the published application base and starts it, with no provisioning.
func (r fcRuntime) make(t *testing.T, name string) {
	t.Helper()
	ours(t, name)
	if _, ok := r.observed(t, name); ok {
		t.Logf("%s stands already: the gate reuses it", name)
		return
	}
	request := fmt.Sprintf(`{"operation":"create","machine":%q,"branch":"master","memory_mib":%d}`, name, o6Memory)
	began := time.Now()
	out, err := forgeCLI(t, request, "host", "runtime", "lifecycle", "run", "machine")
	if err != nil {
		t.Fatalf("make %s: %v\n%s", name, err, out)
	}
	t.Logf("made %s in %s", name, time.Since(began).Round(time.Second))
}

// remove deletes the machine through the CLI, once the run is over, and answers whether it
// is gone or deliberately kept.
func (r fcRuntime) remove(t *testing.T, name string) bool {
	t.Helper()
	ours(t, name)
	if os.Getenv("SOMEWHERE_FIRECRACKER_KEEP") == "1" {
		t.Logf("SOMEWHERE_FIRECRACKER_KEEP=1: %s is kept", name)
		return true
	}
	// The CLI's destruction analysis reads a machine's repositories only while it runs. The
	// gate's machine was never provisioned, so the one issue it may report is that the
	// machine is stopped. Any other issue leaves the machine for a person to look at. A
	// running machine is stopped first: its delete would read it through about 160 guest
	// commands, some 150 s, for repositories it never had.
	if now, ok := r.observed(t, name); ok && now.State == "running" {
		if out, err := runtimeCLI(t, "", "host", "runtime", "stop", now.Machine.ID); err != nil {
			t.Logf("stop %s before its delete: %v\n%s; the delete reads it running", name, err, out)
		}
	}
	path := os.Getenv("SOMEWHERE_FIRECRACKER_CLI")
	if path == "" {
		home, _ := os.UserHomeDir()
		path = filepath.Join(home, ".local", "bin", "forge")
	}
	analyse := exec.Command(path, "machine", "destroy", name, "--dry-run", "-o", "json") // #nosec G204 -- the installed forge with the gate's fixed arguments.
	ownGroup(analyse)
	dry, _ := analyse.Output()
	var analysis struct {
		Analysis struct {
			Issues []struct {
				Kind   string `json:"kind"`
				Detail string `json:"detail"`
			} `json:"issues"`
		} `json:"analysis"`
	}
	if err := json.Unmarshal(dry, &analysis); err != nil {
		t.Errorf("the destruction analysis of %s: %v\n%s", name, err, dry)
		return false
	}
	args := []string{"host", "runtime", "lifecycle", "delete", name}
	for _, issue := range analysis.Analysis.Issues {
		if issue.Kind != "not-running" {
			t.Errorf("%s is left: its destruction analysis reports %s: %s", name, issue.Kind, issue.Detail)
			return false
		}
		args = []string{"host", "runtime", "lifecycle", "delete", "--force", name}
	}
	t.Logf("delete %s: the analysis reports %v", name, analysis.Analysis.Issues)
	if out, err := forgeCLI(t, "", args...); err != nil {
		t.Errorf("delete %s: %v\n%s", name, err, out)
		return false
	}
	if _, ok := r.observed(t, name); ok {
		t.Errorf("%s still stands after its delete", name)
		return false
	}
	return true
}

// fcDriver drives the test daemon over the run.
type fcDriver struct {
	*killDriver
	runtime fcRuntime
	machine string
	id      string
	// before is every other machine's launch history when the scenario began.
	before map[string]launchAttempt
	// settled is the runtime's observation the last row's verdict read, kept for the next
	// reset while nothing has acted on the machine since.
	settled *settledObservation
}

// settledObservation is an observation of the machine at rest, with the number of Intents
// the run had sent when it was read.
type settledObservation struct {
	state, desired string
	sent           int
}

// keep holds now for the next reset when it is at rest: neither unknown nor on its way, and
// in the state it is asked to be in. ownership is the row's standing; an unknown is resolved
// through the daemon, which may act, so its observation is not kept.
func (d *fcDriver) keep(now machineObservation, ownership string) {
	d.settled = nil
	switch now.State {
	case "", "unknown", "starting", "stopping":
		return
	}
	if now.State != now.Desired || strings.HasPrefix(ownership, "unknown ") {
		return
	}
	d.settled = &settledObservation{state: now.State, desired: now.Desired, sent: len(d.sent)}
}

// kept answers the observation keep held and forgets it. It holds only while the run has sent
// no Intent and not restarted the daemon since.
func (d *fcDriver) kept() (machineObservation, bool) {
	s := d.settled
	d.settled = nil
	if s == nil || s.sent != len(d.sent) {
		return machineObservation{}, false
	}
	var now machineObservation
	now.State, now.Desired = s.state, s.desired
	return now, true
}

// restart restarts the test daemon, which may act on the machine as it opens, so a kept
// observation no longer holds.
func (d *fcDriver) restart(value map[string]any) {
	d.settled = nil
	d.killDriver.restart(value)
}

func (d *fcDriver) argument() map[string]any {
	ours(d.t, d.machine)
	return map[string]any{"machine": "firecracker/" + d.machine}
}

// ownershipRow is the ownership View's row for the machine.
func (d *fcDriver) ownershipRow() map[string]any {
	status, data, err := d.h.Do(http.MethodGet, "/v1/views/ownership?rows=1000&bytes=1048576", nil)
	var view struct {
		Rows []map[string]any `json:"rows"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
		d.t.Fatalf("the ownership View: %d %v %s", status, err, data)
	}
	for _, row := range view.Rows {
		if strings.HasSuffix(fmt.Sprint(row["resource"]), "/"+d.machine) {
			return row
		}
	}
	return nil
}

func (d *fcDriver) ownership() string {
	row := d.ownershipRow()
	if row == nil {
		return "no row"
	}
	owner, _ := row["owner"].(map[string]any)
	return fmt.Sprintf("%v owner %v", row["standing"], owner["operation"])
}

// adopt takes the machine as it is, with the arguments the ownership View's next action
// names, once the test daemon lists it unaccounted.
func (d *fcDriver) adopt() {
	// The daemon's first inventory read runs as itself after it opens.
	if !wait.ForEvery(time.Minute, 250*time.Millisecond, d.listed) {
		d.t.Fatalf("the test daemon's machines View never listed %s", d.machine)
	}
	// A machine at rest does no work, so it is not unaccounted: its first owned write
	// creates its owner.
	if now, _ := d.observed(); now.State != "running" {
		d.t.Logf("%s is %s: nothing to adopt", d.machine, now.State)
		return
	}
	row := d.ownershipRow()
	if row == nil || row["standing"] != "unaccounted" {
		d.t.Logf("adoption: the ownership View shows %v", row)
		if row != nil && row["standing"] == "confirmed" {
			return
		}
		d.t.Fatalf("the test daemon does not list %s unaccounted", d.machine)
	}
	next, _ := row["next_action"].(map[string]any)
	arguments, _ := next["arguments"].(map[string]any)
	if next["capability"] != "machine.adopt.v1" || arguments == nil {
		d.t.Fatalf("the ownership View's next action: %v", next)
	}
	ours(d.t, fmt.Sprint(arguments["machine"]))
	if op := d.run("adopt-"+d.machine, "machine.adopt.v1", arguments); op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("adopt %s ended %s", d.machine, op.State)
	}
}

// listed says whether the test daemon's machines View lists the machine.
func (d *fcDriver) listed() bool {
	status, data, err := d.h.Do(http.MethodGet, "/v1/views/machines?rows=1000&bytes=1048576", nil)
	return err == nil && status == http.StatusOK && strings.Contains(string(data), `"firecracker/`+d.machine+`"`)
}

// bring takes the machine to state through the test daemon's own start or stop.
//
// The first check is the last row's settled observation where keep held one, as nothing has
// acted on the machine since; otherwise it reads the runtime.
func (d *fcDriver) bring(state string, key string) {
	now, ok := d.kept()
	if !ok {
		if now, ok = d.observed(); !ok {
			d.t.Fatalf("the runtime lists no %s", d.machine)
		}
	}
	if now.State == state && now.Desired == state {
		return
	}
	capability := map[string]string{"running": "machine.start.v1", "stopped": "machine.stop.v1"}[state]
	op := d.run(key, capability, d.argument())
	if op.State != contract.OperationStateSucceeded {
		d.setupFailed(key, capability, string(op.State), "", fmt.Sprintf("%s ended %s", capability, op.State))
	}
	// Under load the runtime observes a machine unknown while its guest's control channel
	// is slow to answer: the setup waits two minutes for it to settle before it gives up.
	_ = wait.ForEvery(2*time.Minute, 2*time.Second, func() bool {
		now, _ = d.observed()
		return now.State == state
	})
	if now.State != state {
		d.setupFailed(key, capability, string(op.State), now.State+"/"+now.Desired,
			fmt.Sprintf("%s is %s two minutes after its %s succeeded, not %s", d.machine, now.State, capability, state))
	}
}

// setupFailed records a setup that did not reach its state as a failing row, so the record
// the cleanup writes says why the run stopped, and ends the run; the cleanup removes the
// machine as a normal end does.
func (d *fcDriver) setupFailed(key, capability, outcome, runtime, why string) {
	row := killRow{
		Scenario: "setup", Capability: capability, Death: "none: " + key,
		Outcome: outcome, Ownership: d.ownership(), Engine: runtime, Verdict: "FAIL: " + why,
	}
	d.retried(&row)
	d.rows = append(d.rows, row)
	d.t.Fatalf("setup: %s", why)
}

// fcScenario is one capability the gate kills.
type fcScenario struct {
	name       string
	capability string
	from, to   string
	// The runtime request a death follows and an answer is lost at.
	method, path string
}

var fcScenarios = []fcScenario{
	{name: "start", capability: "machine.start.v1", from: "stopped", to: "running", method: "POST", path: "/start"},
	{name: "stop", capability: "machine.stop.v1", from: "running", to: "stopped", method: "POST", path: "/stop"},
}

// fcTruth is what the runtime and systemd show about one run.
type fcTruth struct {
	attempts  []launchAttempt // the machine's new launch attempts
	ours      int             // of them, under the Operation's request ID
	state     string
	desired   string
	unit      string
	liveUnits int
	// observed is the observation state and desired came from.
	observed machineObservation
}

func (tr fcTruth) String() string {
	return fmt.Sprintf("new launches %d (under its request %d), %s/%s, unit %s, live units %d",
		len(tr.attempts), tr.ours, tr.state, tr.desired, tr.unit, tr.liveUnits)
}

func (d *fcDriver) truth(before map[string]bool, operation string) fcTruth {
	var out fcTruth
	want := startRequestID(operation)
	for _, a := range d.runtime.mine(d.t, d.id) {
		if !before[a.ID] {
			out.attempts = append(out.attempts, a)
			if a.RequestID == want {
				out.ours++
			}
		}
	}
	// The runtime observes a running machine unknown for moments while its guest's control
	// channel does not answer, and a machine on its way as starting or stopping: the truth
	// is what it settles to within a minute.
	var now machineObservation
	_ = wait.ForEvery(time.Minute, time.Second, func() bool {
		var ok bool
		if now, ok = d.observed(); !ok {
			d.t.Fatalf("the runtime no longer lists %s", d.machine)
		}
		return now.State != "unknown" && now.State != "starting" && now.State != "stopping"
	})
	out.state, out.desired = now.State, now.Desired
	out.observed = now
	out.unit = unit(d.id, now.AttemptID)
	out.liveUnits = liveUnits(d.t, d.id)
	return out
}

func (d *fcDriver) attemptIDs() map[string]bool {
	out := map[string]bool{}
	for _, a := range d.runtime.mine(d.t, d.id) {
		out[a.ID] = true
	}
	return out
}

// fcJudge compares Forge's outcome with the runtime's truth.
func fcJudge(s fcScenario, op contract.Operation, tr fcTruth, ownership string) string {
	var problems []string
	switch {
	case op.State == contract.OperationStateOutcomeUnknown && !strings.HasPrefix(ownership, "unknown "):
		problems = append(problems, "unknown and the ownership View shows "+ownership)
	case op.State == contract.OperationStateSucceeded && !strings.HasPrefix(ownership, "confirmed "):
		problems = append(problems, "succeeded and the ownership View shows "+ownership)
	}
	if tr.liveUnits > 1 {
		problems = append(problems, fmt.Sprintf("%d live units", tr.liveUnits))
	}
	if s.name == "start" {
		if len(tr.attempts) > 1 {
			problems = append(problems, fmt.Sprintf("%d launches", len(tr.attempts)))
		}
		if len(tr.attempts) != tr.ours {
			problems = append(problems, "a launch under another request ID")
		}
	} else if len(tr.attempts) != 0 {
		problems = append(problems, fmt.Sprintf("a stop made %d launches", len(tr.attempts)))
	}
	switch op.State {
	case contract.OperationStateSucceeded:
		if tr.state != s.to {
			problems = append(problems, "succeeded and the machine is "+tr.state)
		}
		if s.name == "start" && (tr.ours != 1 || !strings.HasSuffix(tr.unit, "/active/running")) {
			problems = append(problems, fmt.Sprintf("succeeded with %d launches under its request and unit %s", tr.ours, tr.unit))
		}
		if s.name == "stop" && tr.liveUnits != 0 {
			problems = append(problems, "stopped and a unit is live")
		}
	case contract.OperationStateOutcomeUnknown:
		// Evidence only: unknown is an answer, and keeps the machine owned.
	default:
		if s.name == "start" && len(tr.attempts) != 0 {
			problems = append(problems, fmt.Sprintf("%s and the runtime made a launch", op.State))
		}
	}
	if len(problems) == 0 {
		return "pass"
	}
	return "FAIL: " + strings.Join(problems, "; ")
}

// once runs one kill and answers false when the death was never reached.
func (d *fcDriver) once(s fcScenario, n int, death string, die map[string]any) bool {
	t := d.t
	d.bring(s.from, fmt.Sprintf("setup-%s-%d", s.name, n))
	key := fmt.Sprintf("kill-%s-%d", s.name, n)
	before := d.attemptIDs()
	logged := d.logSize()
	d.restart(map[string]any{"die": die})
	_, _ = d.send(key, s.capability, d.argument())
	code, err := d.h.Wait(3 * time.Minute)
	died := time.Now()
	if err != nil {
		op := d.settle(d.mustSend(key, s.capability, d.argument()))
		if op.State != contract.OperationStateSucceeded {
			t.Errorf("%s %s: the undisturbed run ended %s", s.name, death, op.State)
		}
		return false
	}
	if why := d.died(logged); !strings.Contains(why, "harness.die") || code != -1 {
		t.Errorf("%s %s: the daemon exited %d without the harness's death: %s", s.name, death, code, why)
	}
	d.restart(map[string]any{})
	op := d.settle(d.mustSend(key, s.capability, d.argument()))
	timing := d.timing(died)
	d.record(s, death, op, d.truth(before, op.ID), timing)
	return true
}

// timing is a row's restart to observation from `from`, read as soon as its Operation
// settled: to now, and to the ownership View showing the machine confirmed.
func (d *fcDriver) timing(from time.Time) recoveryTiming {
	timing := recoveryTiming{settled: time.Since(from)}
	timing.confirmed, timing.observed = awaitStanding(from, d.ownership, func(s string) bool { return strings.HasPrefix(s, "confirmed ") })
	return timing
}

// lost runs the scenario with the runtime's answer lost at the socket, the daemon alive.
func (d *fcDriver) lost(s fcScenario) {
	d.bring(s.from, "setup-"+s.name+"-lost")
	before := d.attemptIDs()
	d.restart(map[string]any{"lose": map[string]any{"method": s.method, "path": s.path}})
	sent := time.Now()
	op := d.run("lost-"+s.name, s.capability, d.argument())
	timing := d.timing(sent)
	d.record(s, "none: the answer to "+s.method+" "+s.path+" lost", op, d.truth(before, op.ID), timing)
	d.restart(map[string]any{})
}

func (d *fcDriver) record(s fcScenario, death string, op contract.Operation, tr fcTruth, timing recoveryTiming) {
	ownership := d.ownership()
	row := killRow{
		Scenario: s.name, Capability: s.capability, Death: death,
		Journal: d.journalOf(op), Outcome: string(op.State),
		Ownership: ownership, Engine: tr.String(),
		Verdict: fcJudge(s, op, tr, ownership),
	}
	timed(&row, timing)
	d.retried(&row)
	if row.Verdict != "pass" {
		d.t.Errorf("%s %s: %s (Forge %s, runtime %s)", s.name, death, row.Verdict, op.State, tr)
	}
	if strings.HasPrefix(ownership, "unknown ") {
		row.Ownership += "; " + d.resolve()
	}
	d.rows = append(d.rows, row)
	d.keep(tr.observed, ownership)
}

// resolve answers the ownership View's next action for an unknown as a person would, by
// observing again, so the next run starts from a machine whose standing is known.
func (d *fcDriver) resolve() string {
	row := d.ownershipRow()
	next, _ := row["next_action"].(map[string]any)
	owner, _ := next["operation"].(string)
	if next["capability"] != kernel.CapabilityResolve || owner == "" {
		d.t.Fatalf("the unknown's next action: %v", next)
	}
	arguments := map[string]any{"resolution": "observe_again", "evidence": "The live gate reads the runtime's launch history and observation again."}
	if given, ok := next["arguments"].(map[string]any); ok {
		if unknown, ok := given["unknown"]; ok {
			arguments["unknown"] = unknown
		}
	}
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		d.t.Fatal(err)
	}
	schema, _ := kernel.KernelSchema(kernel.CapabilityResolve)
	status, data, err := d.h.Do(http.MethodPost, "/v1/operations/"+owner+"/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "capability": kernel.CapabilityResolve,
		"key": fmt.Sprintf("resolve-%d", len(d.rows)), "arguments": arguments,
		"authority": daemonID(d.t, d.h), "payload_digest": digest, "schema": schema,
	})
	if err != nil || status >= 300 {
		d.t.Fatalf("resolve: %d %v %s", status, err, data)
	}
	var standing string
	if wait.ForEvery(time.Minute, 250*time.Millisecond, func() bool {
		standing = d.ownership()
		return !strings.HasPrefix(standing, "unknown ")
	}) {
		return "observed again: " + standing
	}
	return "observed again: still " + d.ownership()
}

// dry runs the scenario undisturbed with every boundary recorded and answers how many
// boundaries its Operation reaches.
func (d *fcDriver) dry(s fcScenario) int {
	d.bring(s.from, "setup-"+s.name+"-dry")
	_ = os.Remove(boundariesPath(d.h))
	d.restart(map[string]any{"record_boundaries": true})
	op := d.run("dry-"+s.name, s.capability, d.argument())
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("the dry run of %s ended %s", s.name, op.State)
	}
	count := 0
	for _, b := range recorded(d.t, d.h) {
		if b.Capability == s.capability {
			count++
			d.t.Logf("%s boundary %d: after %s (seq %d, transaction %d)", s.name, count, b.After, b.Seq, b.Transaction)
		}
	}
	d.restart(map[string]any{})
	return count
}

// others is every other machine's launch history, row by row.
func (r fcRuntime) others(t *testing.T, mine string) map[string]launchAttempt {
	t.Helper()
	out := map[string]launchAttempt{}
	for _, a := range r.launches(t) {
		if a.MachineID != mine {
			out[a.ID] = a
		}
	}
	return out
}

// fcKillGate is the Firecracker kill gate, as the shared run knows it. The weights are each
// scenario's rows times its settled p95 on 16 November 2026: 11 rows at 28.7 s and 26.2 s.
var fcKillGate = liveGate{
	title: "the live kill gate on the Firecracker kind", recordEnv: "SOMEWHERE_FIRECRACKER_KILL_RECORD", column: "Runtime",
	metric: "durability.firecracker_kill", parallelEnv: fcWidth.env, freshEnv: "SOMEWHERE_FIRECRACKER_KILL_FRESH",
	passesEnv: "SOMEWHERE_FIRECRACKER_KILL_PASSES", weights: map[string]int{"start": 316, "stop": 288},
}

// fcKillMachine is the kill scenario's own machine.
func fcKillMachine(scenario string) string { return o6Machine + "-" + scenario }

func TestTheFirecrackerKindSurvivesARealKillAtEveryBoundary(t *testing.T) {
	if os.Getenv("SOMEWHERE_FIRECRACKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_FIRECRACKER_LIVE=1 runs the live kill gate against this host's Firecracker runtime")
	}
	stop := startLiveStop(t)
	lockFirecrackerGate(t)
	r := newRuntime()
	plan := planFirecrackerRun(t, r, fcKillGate, fcScenarios, func(s fcScenario) string { return s.name }, fcKillMachine, func(string) string { return "" })
	results := make([]killResult, len(plan.scenarios))
	// The record is written however the run ends, a failed setup included, after every
	// scenario's subtest and so after each scenario's machine is removed.
	t.Cleanup(func() { plan.record(t, results, stop) })
	plan.each(t, results, func(t *testing.T, p killPlanned[fcScenario], result *killResult) {
		t.Helper()
		runFirecrackerKill(t, stop.forTest(t), r, plan, p, result)
	})
}

// runFirecrackerKill runs one scenario's kills on its own machine and test daemon.
func runFirecrackerKill(t *testing.T, stop *liveStop, r fcRuntime, plan killPlan[fcScenario], p killPlanned[fcScenario], result *killResult) {
	t.Helper()
	s := p.scenario
	d := startFirecrackerScenario(t, stop, r, plan, p, result, fcKillMachine(s.name),
		gates.Options{Config: o6Config, Files: map[string]string{worldFile: "{}"}}, "durability.firecracker_kill")
	total := d.dry(s)
	t.Logf("%s: %d boundaries", s.name, total)
	for n := 1; n <= total; n++ {
		stop.check()
		if !d.once(s, n, fmt.Sprintf("boundary %d of %d", n, total), map[string]any{"at": "boundary", "capabilities": []string{s.capability}, "nth": n}) {
			t.Errorf("%s: boundary %d of the dry run's %d was never reached", s.name, n, total)
			break
		}
	}
	d.once(s, total+1, "after the answer, before the receipt", map[string]any{"at": "answer", "capability": s.capability})
	what := s.method + " " + s.path
	if !d.once(s, total+2, "after the runtime answered "+what, map[string]any{"at": "engine_answer", "method": s.method, "path": s.path}) {
		t.Errorf("%s: the runtime never answered %s", s.name, what)
	}
	// The client vanishes with the request open: the runtime sees its caller go mid-start.
	if !d.once(s, total+3, fmt.Sprintf("%s in flight for %d ms", what, inFlightMs), map[string]any{"at": "in_flight", "method": s.method, "path": s.path, "after_ms": inFlightMs}) {
		t.Errorf("%s: the runtime was never asked %s", s.name, what)
	}
	d.lost(s)
	d.finish(result)
}

// compare shows that no other machine's launch history changed under a request ID this run
// made, and names every change another actor made meanwhile.
func (d *fcDriver) compare(before, after map[string]launchAttempt, requests map[string]bool) {
	var changed []string
	for id, a := range after {
		b, existed := before[id]
		switch {
		case !existed:
			changed = append(changed, fmt.Sprintf("new %s of machine %s under request %s, now %s", id, a.MachineID, a.RequestID, a.Stage))
		case b.raw != a.raw:
			changed = append(changed, fmt.Sprintf("changed %s of machine %s under request %s, %s to %s", id, a.MachineID, a.RequestID, b.Stage, a.Stage))
		default:
			continue
		}
		if requests[a.RequestID] {
			d.t.Errorf("another machine's launch %s carries a request ID this run made", id)
		}
	}
	for id := range before {
		if _, ok := after[id]; !ok {
			d.t.Errorf("another machine's launch %s left the history", id)
		}
	}
	sort.Strings(changed)
	d.t.Logf("other machines' launch history: %d rows before, %d after, %d changed: %v", len(before), len(after), len(changed), changed)
	d.others = fmt.Sprintf("Other machines' launch history: %d rows before, %d after, %d new or changed, none under a request ID this run made.", len(before), len(after), len(changed))
	for _, c := range changed {
		d.others += "\n- " + c
	}
}
