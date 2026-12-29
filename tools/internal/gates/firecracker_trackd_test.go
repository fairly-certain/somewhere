package gates_test

// Track D on the Firecracker kind (checkpoints-grants-pools.md, "Track D on Firecracker, as
// built"): the live kill gate's rows for capture, revert, retire and fork, each scenario on a
// disposable machine of its own, o6-test-trackd-<scenario>, so the scenarios run at once
// (firecracker_run_test.go); and the live broker row on a fork of o6-test-broker. Both need
// the runtime that serves machine-captures and broker-channels, which
// cli/scripts/runtime-d-install.sh installs. Each refuses to start on a runtime that lists
// neither.
//
// The kill rows run as the Firecracker kill gate's do: a dry run counts the capability's
// journal boundaries, then the daemon dies at each, after the provider's answer, after the
// runtime answered the request, and while the request is in flight, and one run more loses
// the runtime's answer. The truth is read from the runtime: GET /v1/captures,
// /v1/capture-restores and /v1/generation-clones. A fork's copies are made by the runtime's
// clone, which boots each copy twice, so a fork dies only after its answer, after the
// clone's answer and with the clone's answer lost unless SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY=1.
//
// Every write names a machine with the o6-test- prefix. A copy a row makes is named after its
// scenario's machine and deleted through the installed CLI once the row is judged. A row's
// truth is read from the records of its own machine, its captures and the clones of them, so
// the scenarios and the other gates beside it do not count in each other's rows.

import (
	"crypto/sha256"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

const (
	tdMachine = o6Prefix + "trackd"
	tdBroker  = o6Prefix + "broker"
)

// tdConfig is the harness's configuration: the instance names the installed forge, which a
// fork's identity stage and the broker row's guest commands run through.
func tdConfig(forge string) string {
	return o6Config + "      forge: " + forge + "\n"
}

func installedForge() string {
	if path := os.Getenv("SOMEWHERE_FIRECRACKER_CLI"); path != "" {
		return path
	}
	home, _ := os.UserHomeDir()
	return home + "/.local/bin/forge"
}

// requireTrackD refuses a runtime that does not serve what the rows exercise.
func (r fcRuntime) requireTrackD(t *testing.T) {
	t.Helper()
	var status struct {
		Capabilities []string `json:"capabilities"`
		RegistryID   string   `json:"registry_id"`
	}
	r.get(t, "/v1/status", &status)
	for _, need := range []string{"machine-captures", "broker-channels", "complete-generation-clones", "disk-generation-retirement"} {
		if !slices.Contains(status.Capabilities, need) {
			t.Fatalf("the installed runtime lists no %s: run cli/scripts/runtime-d-install.sh first", need)
		}
	}
	if status.RegistryID == "" {
		t.Fatal("the installed runtime reports no registry identity")
	}
}

// tdCapture is one capture as the runtime lists it.
type tdCapture struct {
	ID              string `json:"id"`
	MachineID       string `json:"machine_id"`
	Name            string `json:"name"`
	Stage           string `json:"stage"`
	RequestID       string `json:"request_id"`
	RetireRequestID string `json:"retire_request_id"`
}

// tdRecord is one restore in place, or one generation clone, as the runtime lists it.
type tdRecord struct {
	ID        string `json:"id"`
	MachineID string `json:"machine_id"`
	CaptureID string `json:"capture_id"`
	Stage     string `json:"stage"`
	Machine   struct {
		ID   string `json:"id"`
		Spec struct {
			Name string `json:"name"`
		} `json:"spec"`
	} `json:"machine"`
}

// tdState is what the runtime holds of the track D records, by ID.
type tdState struct {
	captures map[string]tdCapture
	restores map[string]tdRecord
	clones   map[string]tdRecord
}

func (r fcRuntime) trackD(t *testing.T) tdState {
	t.Helper()
	var captures []tdCapture
	var restores, clones []tdRecord
	r.get(t, "/v1/captures", &captures)
	r.get(t, "/v1/capture-restores", &restores)
	r.get(t, "/v1/generation-clones", &clones)
	s := tdState{captures: map[string]tdCapture{}, restores: map[string]tdRecord{}, clones: map[string]tdRecord{}}
	for _, c := range captures {
		s.captures[c.ID] = c
	}
	for _, r := range restores {
		s.restores[r.ID] = r
	}
	for _, c := range clones {
		s.clones[c.ID] = c
	}
	return s
}

// tdScenario is one track D capability the gate kills.
type tdScenario struct {
	name, capability string
	// The runtime request a death follows and an answer is lost at.
	method, path string
	// Whether the daemon dies at every journal boundary of the capability.
	every bool
	// The capability whose effect the provider answers, which the answer death follows. The
	// parent of a staged capability runs no effect itself: its child stage does.
	answered string
}

var tdScenarios = []tdScenario{
	{name: "checkpoint", capability: "machine.checkpoint.v1", answered: "machine.checkpoint.v1", method: "POST", path: "/captures", every: true},
	{name: "revert", capability: "machine.revert.v1", answered: "machine.stage.revert.v1", method: "POST", path: "/restores", every: true},
	{name: "retire", capability: "machine.checkpoint.retire.v1", answered: "machine.stage.retire.v1", method: "POST", path: "/retirement", every: true},
	// A copy is made by the machine stage of its create: the instance's restore.
	{name: "fork", capability: "machine.fork.v1", answered: "machine.stage.machine.v1", method: "POST", path: "/generation-clones"},
}

type tdDriver struct {
	*fcDriver
	// copies are the fork rows' copies still standing, deleted after each row.
	copies []string
	// kept is the newest seal a retire row made, which no retire has named: the next row's
	// older seal.
	kept string
}

// settleLong waits up to thirty minutes, as a fork's clones boot twice each.
func (d *tdDriver) settleLong(id string) contract.Operation {
	var op contract.Operation
	if !wait.ForEvery(30*time.Minute, 250*time.Millisecond, func() bool {
		op = operationByID(d.t, d.h, id)
		return !unsettled(op.State)
	}) {
		d.t.Fatalf("%s did not settle in 30 minutes: %s", id, op.State)
	}
	return op
}

func (d *tdDriver) runLong(key, capability string, arguments map[string]any) contract.Operation {
	return d.settleLong(d.mustSend(key, capability, arguments))
}

// seal takes an undisturbed checkpoint of the stopped machine and answers its Operation.
func (d *tdDriver) seal(key string) string {
	d.bring("stopped", key+"-stop")
	op := d.runLong(key, "machine.checkpoint.v1", d.argument())
	if op.State != contract.OperationStateSucceeded {
		d.setupFailed(key, "machine.checkpoint.v1", string(op.State), "", "the setup's checkpoint ended "+string(op.State))
	}
	return op.ID
}

// reusable answers the seal the last retire row kept newest, once the runtime shows its
// capture ready and never asked to retire, or nothing.
func (d *tdDriver) reusable() string {
	kept := d.kept
	d.kept = ""
	if kept == "" {
		return ""
	}
	// An undisturbed seal's capture is keyed by its Operation's first attempt.
	request := startRequestID(kept)
	var captures []tdCapture
	d.runtime.get(d.t, "/v1/captures", &captures)
	for _, c := range captures {
		if c.MachineID == d.id && c.RequestID == request {
			if c.Stage == "ready" && c.RetireRequestID == "" {
				return kept
			}
			d.t.Logf("the last row's newer seal %s is %s with retire request %q: this row seals twice", kept, c.Stage, c.RetireRequestID)
			return ""
		}
	}
	d.t.Logf("the runtime lists no capture of the last row's newer seal %s: this row seals twice", kept)
	return ""
}

// arguments sets up row n of s and answers its arguments.
func (d *tdDriver) arguments(s tdScenario, n int) map[string]any {
	key := fmt.Sprintf("setup-%s-%d", s.name, n)
	switch s.name {
	case "checkpoint":
		d.bring("stopped", key)
		return d.argument()
	case "revert":
		// The machine's newest capture is the one a revert rolls back to.
		d.seal(key)
		return d.argument()
	case "retire":
		// The machine's last seal is pinned, so the row retires the one before it. The last
		// row's newer seal is this row's older one: no retire named it, and the runtime
		// shows its capture ready. Without it the row seals twice.
		older := d.reusable()
		if older == "" {
			older = d.seal(key + "-older")
		}
		d.kept = d.seal(key + "-newer")
		return map[string]any{"checkpoint": older}
	default:
		d.bring("stopped", key)
		copied := fmt.Sprintf("%s-copy-%d", d.machine, n)
		ours(d.t, copied)
		d.copies = append(d.copies, copied)
		arguments := d.argument()
		arguments["copies"] = []string{copied}
		return arguments
	}
}

// tdTruth is what the runtime shows of one row.
type tdTruth struct {
	newCaptures, newRestores, newClones []string
	retired                             []string
	stuck                               []string
	state                               string
	copies                              []string
}

func (tr tdTruth) String() string {
	return fmt.Sprintf("new captures %d, restores %d, clones %d; retired %v; unfinished %v; %s; copies %v",
		len(tr.newCaptures), len(tr.newRestores), len(tr.newClones), tr.retired, tr.stuck, tr.state, tr.copies)
}

func (d *tdDriver) truthOf(before tdState) (tdTruth, machineObservation) {
	tr := truthFor(d.id, d.machine, before, d.runtime.trackD(d.t))
	observed, _ := d.observed()
	tr.state = observed.State
	return tr, observed
}

// truthFor is what the runtime's records show of one row on the machine id, named machine:
// its own captures and restores, and the clones of its captures or named as its copies.
// Another machine's records, of another scenario or another gate running beside this one, are
// not the row's.
func truthFor(id, machine string, before, now tdState) tdTruth {
	var tr tdTruth
	for cid, c := range now.captures {
		if c.MachineID != id {
			continue
		}
		was, existed := before.captures[cid]
		if !existed {
			tr.newCaptures = append(tr.newCaptures, cid)
		}
		if c.Stage == "retired" && (!existed || was.Stage != "retired") {
			tr.retired = append(tr.retired, cid)
		}
		if c.Stage == "planned" || c.Stage == "retiring" {
			tr.stuck = append(tr.stuck, "capture "+cid+" "+c.Stage)
		}
	}
	for rid, r := range now.restores {
		if r.MachineID != id {
			continue
		}
		if _, existed := before.restores[rid]; !existed {
			tr.newRestores = append(tr.newRestores, rid)
		}
		if r.Stage != "ready" {
			tr.stuck = append(tr.stuck, "restore "+rid+" "+r.Stage)
		}
	}
	for cid, c := range now.clones {
		if now.captures[c.CaptureID].MachineID != id && !strings.HasPrefix(c.Machine.Spec.Name, machine+"-copy-") {
			continue
		}
		if _, existed := before.clones[cid]; !existed {
			tr.newClones = append(tr.newClones, cid)
			tr.copies = append(tr.copies, c.Machine.Spec.Name)
		}
	}
	sort.Strings(tr.newCaptures)
	sort.Strings(tr.newRestores)
	sort.Strings(tr.newClones)
	sort.Strings(tr.retired)
	sort.Strings(tr.stuck)
	sort.Strings(tr.copies)
	return tr
}

// tdJudge compares Forge's outcome with the runtime's records.
func tdJudge(s tdScenario, op contract.Operation, tr tdTruth, ownership string) string {
	var problems []string
	if op.State == contract.OperationStateSucceeded && !strings.HasPrefix(ownership, "confirmed ") && s.name != "retire" {
		problems = append(problems, "succeeded and the ownership View shows "+ownership)
	}
	if len(tr.stuck) != 0 && op.State == contract.OperationStateSucceeded {
		problems = append(problems, "succeeded with unfinished records")
	}
	succeeded := op.State == contract.OperationStateSucceeded
	switch s.name {
	case "checkpoint":
		if len(tr.newCaptures) > 1 || succeeded && len(tr.newCaptures) != 1 {
			problems = append(problems, fmt.Sprintf("%d captures", len(tr.newCaptures)))
		}
	case "revert":
		if len(tr.newRestores) > 1 || succeeded && len(tr.newRestores) != 1 {
			problems = append(problems, fmt.Sprintf("%d restores", len(tr.newRestores)))
		}
		if len(tr.newCaptures) != 0 {
			problems = append(problems, "a revert made a capture")
		}
	case "retire":
		if len(tr.retired) > 1 || len(tr.retired) == 1 && tr.retired[0] == "" {
			problems = append(problems, fmt.Sprintf("retired %v", tr.retired))
		}
		if succeeded && len(tr.retired) != 1 {
			problems = append(problems, "succeeded and nothing was retired")
		}
	case "fork":
		if len(tr.newClones) > 1 {
			problems = append(problems, fmt.Sprintf("%d clones for one copy", len(tr.newClones)))
		}
		// The copy is a clone of the fork's own capture, which the runtime keeps while the
		// copy stands, so the fork keeps its checkpoint on Firecracker.
		if succeeded && (len(tr.newClones) != 1 || len(tr.newCaptures) != 1 || len(tr.retired) != 0) {
			problems = append(problems, "succeeded without one clone from its own checkpoint, kept")
		}
	}
	if len(problems) == 0 {
		return "pass"
	}
	return "FAIL: " + strings.Join(problems, "; ")
}

// dropCopies destroys the fork rows' copies through the runtime's own destroy, by ID. A
// copy is made by the instance's restore, so the CLI's machine stage, which lists the
// published base's clones, does not list it.
func (d *tdDriver) dropCopies() {
	for _, copied := range d.copies {
		destroyCopy(d.t, d.runtime, copied)
	}
	d.copies = nil
}

// destroyCopy destroys the copy named copied, if the runtime holds it, with a request ID
// derived from its machine ID so a retry resumes the same destruction.
func destroyCopy(t *testing.T, r fcRuntime, copied string) {
	t.Helper()
	ours(t, copied)
	observed, ok := r.observed(t, copied)
	if !ok {
		return
	}
	request := fmt.Sprintf("%x", sha256.Sum256([]byte("o6-test-copy\x00"+observed.Machine.ID)))[:32]
	// A running copy's forced destruction was refused once live, so it is stopped first.
	_, _ = runtimeCLI(t, "", "host", "runtime", "stop", observed.Machine.ID)
	if out, err := runtimeCLI(t, "", "host", "runtime", "destroy", "--force", "--request-id", request, observed.Machine.ID); err != nil {
		t.Errorf("destroy %s: %v\n%s", copied, err, out)
	}
}

func (d *tdDriver) row(s tdScenario, death string, op contract.Operation, before tdState, from time.Time) {
	tr, observed := d.truthOf(before)
	timing := d.timing(from)
	ownership := d.ownership()
	row := killRow{
		Scenario: s.name, Capability: s.capability, Death: death,
		Journal: d.journalOf(op), Outcome: string(op.State),
		Ownership: ownership, Engine: tr.String(),
		Verdict: tdJudge(s, op, tr, ownership),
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
	// The copies' deletes act on the copies alone, never on the machine.
	d.keep(observed, ownership)
	d.dropCopies()
}

// once runs one kill of row n and answers false when the death was never reached.
func (d *tdDriver) once(s tdScenario, n int, death string, die map[string]any) bool {
	arguments := d.arguments(s, n)
	key := fmt.Sprintf("kill-%s-%d", s.name, n)
	before := d.runtime.trackD(d.t)
	logged := d.logSize()
	d.restart(map[string]any{"die": die})
	_, _ = d.send(key, s.capability, arguments)
	code, err := d.h.Wait(30 * time.Minute)
	died := time.Now()
	if err != nil {
		op := d.settleLong(d.mustSend(key, s.capability, arguments))
		if op.State != contract.OperationStateSucceeded {
			d.t.Errorf("%s %s: the undisturbed run ended %s: %s", s.name, death, op.State, d.why(op))
		}
		d.dropCopies()
		return false
	}
	if why := d.died(logged); !strings.Contains(why, "harness.die") || code != -1 {
		d.t.Errorf("%s %s: the daemon exited %d without the harness's death: %s", s.name, death, code, why)
	}
	d.restart(map[string]any{})
	op := d.settleLong(d.mustSend(key, s.capability, arguments))
	d.row(s, death, op, before, died)
	return true
}

func (d *tdDriver) lostRow(s tdScenario, n int) {
	arguments := d.arguments(s, n)
	before := d.runtime.trackD(d.t)
	d.restart(map[string]any{"lose": map[string]any{"method": s.method, "path": s.path}})
	sent := time.Now()
	op := d.runLong(fmt.Sprintf("lost-%s-%d", s.name, n), s.capability, arguments)
	d.row(s, "none: the answer to "+s.method+" "+s.path+" lost", op, before, sent)
	d.restart(map[string]any{})
}

// dryRun runs row 0 undisturbed with every boundary recorded and answers how many
// boundaries the capability reaches.
func (d *tdDriver) dryRun(s tdScenario) int {
	arguments := d.arguments(s, 0)
	before := d.runtime.trackD(d.t)
	_ = os.Remove(boundariesPath(d.h))
	d.restart(map[string]any{"record_boundaries": true})
	sent := time.Now()
	op := d.runLong("dry-"+s.name, s.capability, arguments)
	if op.State != contract.OperationStateSucceeded {
		d.t.Fatalf("the dry run of %s ended %s: %s; %s", s.name, op.State, d.entriesOf(op.ID), d.why(op))
	}
	count := 0
	for _, b := range recorded(d.t, d.h) {
		if b.Capability == s.capability {
			count++
		}
	}
	d.restart(map[string]any{})
	d.row(s, "none: the dry run", op, before, sent)
	return count
}

// fcTrackDGate is the track D gate, as the shared run knows it. The weights are each
// scenario's rows times its settled p95 on 16 November 2026, a proxy for its length: revert
// 24 rows at 39.9 s, retire 20 at 24.8 s, fork 5 at 94.3 s and checkpoint 12 at 22.4 s.
var fcTrackDGate = liveGate{
	title: "track D's kill rows on the Firecracker kind", recordEnv: "SOMEWHERE_FIRECRACKER_TRACKD_RECORD", column: "Runtime",
	metric: "durability.firecracker_trackd", parallelEnv: fcWidth.env, freshEnv: "SOMEWHERE_FIRECRACKER_KILL_FRESH",
	passesEnv: "SOMEWHERE_FIRECRACKER_KILL_PASSES", weights: map[string]int{"revert": 958, "retire": 496, "fork": 472, "checkpoint": 269},
}

// tdMachineFor is the track D scenario's own machine.
func tdMachineFor(scenario string) string { return tdMachine + "-" + scenario }

// tdForkEvery is the mode of a fork killed at every boundary, which runs more rows than the
// sample, so a pass of one is not a pass of the other.
const tdForkEvery = "the fork killed at every boundary (SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY=1)"

func TestTrackDOnTheFirecrackerKindSurvivesARealKillAtEveryBoundary(t *testing.T) {
	if os.Getenv("SOMEWHERE_FIRECRACKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_FIRECRACKER_LIVE=1 runs track D's kill rows against this host's Firecracker runtime")
	}
	stop := startLiveStop(t)
	lockFirecrackerGate(t)
	r := newRuntime()
	r.requireTrackD(t)
	// A fork of a managed guest is offered only where forged brokers access, so each daemon
	// names one destination, a stand-in GitLab no row reaches, which the scenarios share.
	tokens := brokerTokens{gitlab: randomToken(t, "glpat-fc-"), basicAPI: randomToken(t, "basicAPI-fc-"), proget: randomToken(t, "proget-fc-"), model: randomToken(t, "sk-fc-")}
	t.Setenv("SOMEWHERE_D2_GITLAB", tokens.gitlab)
	server := startStandIn(t, tokens)
	access := fmt.Sprintf("roots: ca.pem\ndestinations:\n  - {name: gitlab, base: %s/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {basic: {user: oauth2}}, methods: [GET], paths: [/]}\n", server.url)
	options := gates.Options{Config: tdConfig(installedForge()), Forge: installedForge(), Files: map[string]string{
		".config/somewhere/ca.pem":      string(server.ca),
		".config/somewhere/access.yaml": access,
		worldFile:                       "{}",
	}}
	every := os.Getenv("SOMEWHERE_FIRECRACKER_TRACKD_FORK_EVERY") == "1"
	plan := planFirecrackerRun(t, r, fcTrackDGate, tdScenarios, func(s tdScenario) string { return s.name }, tdMachineFor, func(name string) string {
		if name == "fork" && every {
			return tdForkEvery
		}
		return ""
	})
	results := make([]killResult, len(plan.scenarios))
	t.Cleanup(func() { plan.record(t, results, stop) })
	plan.each(t, results, func(t *testing.T, p killPlanned[tdScenario], result *killResult) {
		t.Helper()
		runTrackD(t, stop.forTest(t), r, plan, p, result, options, every)
	})
}

// runTrackD runs one track D scenario's kills on its own machine and test daemon.
func runTrackD(t *testing.T, stop *liveStop, r fcRuntime, plan killPlan[tdScenario], p killPlanned[tdScenario], result *killResult, options gates.Options, every bool) {
	t.Helper()
	s := p.scenario
	d := &tdDriver{fcDriver: startFirecrackerScenario(t, stop, r, plan, p, result, tdMachineFor(s.name), options, "durability.firecracker_trackd")}
	stop.own("the fork rows' copies of "+d.machine, func() bool { d.dropCopies(); return true })
	total := d.dryRun(s)
	t.Logf("%s: %d boundaries", s.name, total)
	if s.every || every {
		for n := 1; n <= total; n++ {
			stop.check()
			if !d.once(s, n, fmt.Sprintf("boundary %d of %d", n, total), map[string]any{"at": "boundary", "capabilities": []string{s.capability}, "nth": n}) {
				t.Errorf("%s: boundary %d of the dry run's %d was never reached", s.name, n, total)
				break
			}
		}
	}
	if !d.once(s, total+1, "after the answer of "+s.answered+", before the receipt", map[string]any{"at": "answer", "capability": s.answered}) {
		t.Errorf("%s: the provider never answered %s", s.name, s.answered)
	}
	what := s.method + " " + s.path
	if !d.once(s, total+2, "after the runtime answered "+what, map[string]any{"at": "engine_answer", "method": s.method, "path": s.path}) {
		t.Errorf("%s: the runtime never answered %s", s.name, what)
	}
	d.lostRow(s, total+3)
	d.finish(result)
}

// guestRun runs argv in the running machine named name through the installed CLI, with
// stdin, as the machine's guest user. The runtime's exec takes the machine's ID.
func guestRun(t *testing.T, r fcRuntime, name, stdin string, argv ...string) (string, error) {
	t.Helper()
	ours(t, name)
	observed, ok := r.observed(t, name)
	if !ok {
		t.Fatalf("the runtime lists no %s", name)
	}
	args := append([]string{"host", "runtime", "exec", "--runtime-socket", o6Socket, "--", observed.Machine.ID}, argv...)
	return runtimeCLI(t, stdin, args...)
}

// TestBrokeredAccessOnAFirecrackerGuest is D2's first rows on Firecracker: a fork's copy is
// given a broker channel, the runtime relays its guest's vsock port 7700 to the socket forged
// opens, and a request from the guest reaches a stand-in GitLab with no token on its disk.
// Revoking the grant fails the next request.
func TestBrokeredAccessOnAFirecrackerGuest(t *testing.T) {
	if os.Getenv("SOMEWHERE_FIRECRACKER_LIVE") != "1" {
		t.Skip("SOMEWHERE_FIRECRACKER_LIVE=1 runs brokered access against this host's Firecracker runtime")
	}
	stop := startLiveStop(t)
	lockFirecrackerGate(t)
	lockFirecrackerMachine(t, tdBroker)
	r := newRuntime()
	r.requireTrackD(t)
	r.make(t, tdBroker)
	copied := tdBroker + "-copied"
	stop.own(tdBroker+" and its copied on the Firecracker runtime", func() bool {
		destroyCopy(t, r, copied)
		return r.remove(t, tdBroker)
	})
	var rows []string
	finished := false
	t.Cleanup(func() {
		table := "| Row | What happened | Verdict |\n| --- | --- | --- |\n" + strings.Join(rows, "\n") + "\n"
		if ended := unfinished(stop, finished); ended != "" {
			table += fmt.Sprintf("\nNot run: the gate %s after the rows above.\n", ended)
		}
		t.Logf("brokered access on a Firecracker guest:\n%s", table)
		if path := os.Getenv("SOMEWHERE_FIRECRACKER_BROKER_RECORD"); path != "" {
			if err := os.WriteFile(path, []byte(table), 0o600); err != nil {
				t.Errorf("write the record: %v", err)
			}
		}
	})
	row := func(name, what string, ok bool) {
		verdict := "pass"
		if !ok {
			verdict = "FAIL"
			t.Errorf("%s: %s", name, what)
		}
		rows = append(rows, fmt.Sprintf("| %s | %s | %s |", name, strings.ReplaceAll(what, "|", "/"), verdict))
	}
	tokens := brokerTokens{gitlab: randomToken(t, "glpat-fc-"), basicAPI: randomToken(t, "basicAPI-fc-"), proget: randomToken(t, "proget-fc-"), model: randomToken(t, "sk-fc-")}
	t.Setenv("SOMEWHERE_D2_GITLAB", tokens.gitlab)
	server := startStandIn(t, tokens)
	access := fmt.Sprintf("roots: ca.pem\ndestinations:\n  - {name: gitlab, base: %s/gitlab, account: SOMEWHERE_D2_GITLAB, credential: {basic: {user: oauth2}}, methods: [GET, POST], paths: [/]}\n", server.url)
	approvals := brokerApprovals
	h := gates.Start(t, gates.Options{
		Config: tdConfig(installedForge()), Forge: installedForge(), Approvals: &approvals,
		Files: map[string]string{
			".config/somewhere/ca.pem":      string(server.ca),
			".config/somewhere/access.yaml": access,
			worldFile:                       "{}",
		},
	})
	made, _ := r.observed(t, tdBroker)
	d := &tdDriver{fcDriver: &fcDriver{
		killDriver: &killDriver{t: t, h: h, schemas: map[string]string{}, stop: stop},
		runtime:    r, machine: tdBroker, id: made.Machine.ID,
	}}
	d.adopt()
	d.bring("stopped", "broker-stop")
	arguments := d.argument()
	arguments["copies"] = []string{copied}
	op := d.runLong("broker-fork", "machine.fork.v1", arguments)
	row("a fork of a managed guest on a Firecracker instance that brokers access", string(op.State), op.State == contract.OperationStateSucceeded)
	if op.State != contract.OperationStateSucceeded {
		t.Fatalf("the fork ended %s: %s; %s", op.State, d.entriesOf(op.ID), d.why(op))
	}
	observed, _ := r.observed(t, copied)
	var full struct {
		Machines []struct {
			Machine struct {
				ID string `json:"id"`
			} `json:"machine"`
			BrokerChannel string `json:"broker_channel"`
		} `json:"machines"`
	}
	r.get(t, "/v1/observations", &full)
	channel := ""
	for _, m := range full.Machines {
		if m.Machine.ID == observed.Machine.ID {
			channel = m.BrokerChannel
		}
	}
	row("the runtime binds the copied to the channel forged made", channel, channel != "")
	intents := t.TempDir()
	granted := forge(h, intents, "access", "grant", "firecracker/"+copied, "gitlab", "--key", "grant-fc-gitlab")
	row("grant gitlab with forge access grant", strings.TrimSpace(granted.stdout), granted.err == nil)
	guestd, err := os.ReadFile(gates.Binary(t, "SOMEWHERE_GUESTD_STATIC")) // #nosec G304 -- the gate target's build.
	if err != nil {
		t.Fatal(err)
	}
	if out, err := guestRun(t, r, copied, string(guestd), "sh", "-c", "cat > /tmp/sw-guestd && chmod 700 /tmp/sw-guestd && (setsid /tmp/sw-guestd --forward-broker vsock:7700 >/dev/null 2>&1 &)"); err != nil {
		t.Fatalf("the forwarder did not start in the guest: %v\n%s", err, out)
	}
	awaitListening(t, forwarderListen, func() string { out, _ := guestRun(t, r, copied, "", "cat", "/proc/net/tcp"); return out })
	out, err := guestRun(t, r, copied, "", "curl", "-sS", "http://127.0.0.1:7700/gitlab/api/v4/user")
	row("a request from the guest reaches GitLab through vsock and the broker", strings.TrimSpace(out), err == nil && strings.Contains(out, "gate"))
	found, _ := guestRun(t, r, copied, "", "sh", "-c", "grep -rIl -e "+tokens.gitlab+" /home /etc /tmp 2>/dev/null; env | grep -c "+tokens.gitlab+"; true")
	row("no token on the guest's disk or in its environment", strings.TrimSpace(found), !strings.Contains(found, "/"))
	revoked := forge(h, intents, "access", "revoke", "firecracker/"+copied, "gitlab", "--key", "revoke-fc-gitlab")
	row("revoke with forge access revoke", strings.TrimSpace(revoked.stdout), revoked.err == nil)
	before := server.count("gitlab")
	out, _ = guestRun(t, r, copied, "", "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:7700/gitlab/api/v4/user")
	code := strings.TrimSpace(out)
	row("the next request after the revoke is refused and never reaches GitLab", code, code != "200" && code != "" && server.count("gitlab") == before)
	finished = true
}
