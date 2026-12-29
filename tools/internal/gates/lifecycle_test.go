package gates_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// lifecycleConfig configures the harness with one fake instance, apple, holding int-9313
// running: the fake kind runs the Apple flow's stages, each counted in its ledger.
const lifecycleConfig = `fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
`

// stages is the Apple flow a provision runs, in order.
var stages = []string{"credentials", "companion", "repositories", "build", "stack"}

// journalEntry is what these tests read from a journal entry.
type journalEntry struct {
	Seq     int64           `json:"seq"`
	Kind    string          `json:"kind"`
	Intent  string          `json:"intent"`
	Key     string          `json:"key"`
	Applied string          `json:"applied"`
	Stage   string          `json:"stage"`
	Child   *journalChild   `json:"child"`
	Body    json.RawMessage `json:"-"`
}

// journalChild is a child entry's child.
type journalChild struct {
	Key string  `json:"key"`
	ID  *string `json:"id"`
}

// entriesOf reads -o jsonl output as journal entries.
func entriesOf(t *testing.T, out string) []journalEntry {
	t.Helper()
	var entries []journalEntry
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var e journalEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("not an entry: %s", line)
		}
		e.Body = json.RawMessage(line)
		entries = append(entries, e)
	}
	return entries
}

// operationByID reads one Operation.
func operationByID(t *testing.T, h *gates.Harness, id string) contract.Operation {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/operations/"+id, nil)
	var op contract.Operation
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &op) != nil {
		t.Fatalf("GET /v1/operations/%s: %d %v %s", id, status, err, data)
	}
	return op
}

// childID is the Operation the parent dispatched for stage, once it has.
func childID(op contract.Operation, stage string) string {
	if op.Children == nil {
		return ""
	}
	for _, child := range *op.Children {
		if child.Key == stage && child.ID != nil {
			return *child.ID
		}
	}
	return ""
}

// runningStage waits until the parent's stage has been dispatched and runs, and answers it.
func runningStage(t *testing.T, h *gates.Harness, parent, stage string) string {
	t.Helper()
	var id string
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		id = childID(operationByID(t, h, parent), stage)
		return id != "" && operationByID(t, h, id).State == contract.OperationStateRunning
	}) {
		t.Fatalf("the %s stage of %s never ran: %+v", stage, parent, operationByID(t, h, parent))
	}
	return id
}

// stageRuns is how many times each stage ran its work, from the fake's truth ledger.
func stageRuns(t *testing.T, h *gates.Harness) map[string]int {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodGet, "/ledger?instance=apple", nil)
	var ledger struct {
		Effects map[string]int `json:"effects"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &ledger) != nil {
		t.Fatalf("the ledger: %d %v %s", status, err, data)
	}
	runs := map[string]int{}
	for action, n := range ledger.Effects {
		if stage, ok := strings.CutPrefix(action, "stage."); ok {
			runs[stage] = n
		}
	}
	return runs
}

// fault arms a fault on the fake instance through the control socket.
func fault(t *testing.T, h *gates.Harness, kind, stage string) {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodPost, "/faults", map[string]any{"instance": "apple", "kind": kind, "stage": stage})
	if err != nil || status != http.StatusOK {
		t.Fatalf("arm %s on %s: %d %v %s", kind, stage, status, err, data)
	}
}

// release clears every fault on the fake instance, letting a held stage run.
func release(t *testing.T, h *gates.Harness) {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodDelete, "/faults?instance=apple", nil)
	if err != nil || status != http.StatusOK {
		t.Fatalf("clear the faults: %d %v %s", status, err, data)
	}
}

// journal is the Operation's whole journal, read from its event stream, which ends once
// the Operation has settled.
func journal(t *testing.T, h *gates.Harness, id string) []journalEntry {
	t.Helper()
	stream := openEvents(t, h, "/v1/operations/"+id+"/events")
	var out bytes.Buffer
	for {
		e := stream.next(t, 5*time.Second)
		if e.name == "resnapshot" {
			t.Fatalf("the journal of %s was cut: %s", id, e.data)
		}
		out.WriteString(e.data + "\n")
		var entry journalEntry
		if json.Unmarshal([]byte(e.data), &entry) == nil && entry.Kind == "settled" {
			return entriesOf(t, out.String())
		}
	}
}

// The M2 composite gate against the Rust forged, as the Go test of the same name runs it
// against the Go daemon: forge machine provision is accepted, -o jsonl prints the parent's
// journal entries with a progress entry per stage and one child entry per dispatch, the
// human output prints each stage as it begins and the composed result, and every stage ran
// once per provision.
func TestTheCLIsProvisionRunsAsAComposite(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()

	r := forge(h, intents, "machine", "provision", "apple/int-9313", "--branch", "INT-9313", "-o", "jsonl")
	if r.err != nil {
		t.Fatalf("provision: %v\n%s", r.err, r.stderr)
	}
	var progress, children []string
	for _, e := range entriesOf(t, r.stdout) {
		switch {
		case e.Intent == "progress":
			progress = append(progress, e.Stage)
		case e.Intent == "child" && e.Child != nil && e.Child.ID != nil:
			children = append(children, e.Child.Key)
		}
	}
	if !slices.Equal(progress, append(slices.Clone(stages), "done")) || !slices.Equal(children, stages) {
		t.Fatalf("progress %v, children %v\n%s", progress, children, r.stdout)
	}
	r = forge(h, intents, "machine", "provision", "apple/int-9313", "--branch", "INT-9314")
	if r.err != nil || !strings.Contains(r.stdout, "provisioned apple/int-9313 for branch INT-9314") || !strings.Contains(r.stderr, "→ build (4/5)") {
		t.Fatalf("human provision: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	runs := stageRuns(t, h)
	for _, stage := range stages {
		if runs[stage] != 2 {
			t.Errorf("%s ran %d times over two provisions", stage, runs[stage])
		}
	}
}

// machine.provision.v1 declares when_busy steer over offline (S12) against the Rust
// forged, as the Go core test of the same name: while the companion stage runs, a steer to
// offline applies at once, at the boundary the waiting parent is at, and a queue applies
// once the companion has settled and the parent is idle. The stages dispatched after that
// run offline and the ones before do not; the companion stage itself, which declares no
// when_busy, refuses a steer with when-busy-rejected, naming its declaration.
func TestAProvisionTakesASteerBeforeItsNextStage(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	fault(t, h, "hold_stage", "companion")

	r := forge(h, intents, "machine", "provision", "apple/int-9313", "--branch", "INT-9299", "--key", "cli-provision-int-9299", "--no-wait", "-o", "json")
	var parent contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &parent) != nil {
		t.Fatalf("provision: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	companion := runningStage(t, h, parent.ID, "companion")

	for _, verb := range []string{"steer", "queue"} {
		if r := forge(h, intents, "operation", verb, parent.ID, `{"offline": true}`); r.err != nil {
			t.Fatalf("%s: %v\n%s\n%s", verb, r.err, r.stdout, r.stderr)
		}
	}
	refused := forge(h, intents, "operation", "steer", companion, `{"offline": true}`, "-o", "json")
	var compacted bytes.Buffer
	_ = json.Compact(&compacted, []byte(refused.stdout))
	if refused.err == nil || !strings.Contains(refused.err.Error(), "SW_WHEN_BUSY_REJECTED") || !strings.Contains(compacted.String(), `"declared":"reject"`) {
		t.Fatalf("a steer of the companion stage: %v\n%s\n%s", refused.err, refused.stdout, refused.stderr)
	}

	var steered contract.Operation
	if !wait.ForEvery(10*time.Second, 20*time.Millisecond, func() bool {
		steered = operationByID(t, h, parent.ID)
		var arguments struct {
			Offline bool `json:"offline"`
		}
		data, _ := json.Marshal(steered.Arguments)
		return json.Unmarshal(data, &arguments) == nil && arguments.Offline
	}) {
		t.Fatalf("the steer never applied while the companion ran: %+v", steered)
	}
	if steered.State != contract.OperationStateWaiting || operationByID(t, h, companion).State != contract.OperationStateRunning {
		t.Fatalf("parent %s, companion %s", steered.State, operationByID(t, h, companion).State)
	}

	release(t, h)
	if op := byKey(t, h, "cli-provision-int-9299"); op.State != contract.OperationStateSucceeded {
		t.Fatalf("the provision ended %s %+v", op.State, op.Result)
	}
	var steers []journalEntry
	for _, e := range journal(t, h, parent.ID) {
		if e.Intent == "steer" || e.Intent == "queue" {
			steers = append(steers, e)
		}
	}
	// A live daemon applies the steer at the boundary as soon as it is admitted, so it may
	// apply before the queue arrives; each is admitted before it applies, and the queue
	// applies last, at idle, once the companion has settled.
	got := map[string][]string{}
	for _, e := range steers {
		got[e.Intent] = append(got[e.Intent], e.Applied)
	}
	last := ""
	if len(steers) > 0 {
		last = steers[len(steers)-1].Intent + "/" + steers[len(steers)-1].Applied
	}
	if !slices.Equal(got["steer"], []string{"", "boundary"}) || !slices.Equal(got["queue"], []string{"", "idle"}) || last != "queue/idle" {
		t.Fatalf("the steer and queue entries %v, last %s", got, last)
	}
	op := operationByID(t, h, parent.ID)
	for stage, want := range map[string]bool{
		"credentials": false, "companion": false, "repositories": true, "build": true, "stack": true,
	} {
		child := operationByID(t, h, childID(op, stage))
		var arguments struct {
			Offline bool `json:"offline"`
		}
		data, _ := json.Marshal(child.Arguments)
		if err := json.Unmarshal(data, &arguments); err != nil || arguments.Offline != want {
			t.Errorf("%s ran with offline %t: %s", stage, arguments.Offline, data)
		}
	}
	if runs := stageRuns(t, h); runs["companion"] != 1 {
		t.Errorf("the companion ran %d times", runs["companion"])
	}
}

// A cancel of a composite runs bottom-up (kernel.md, Operation): forge operation cancel of
// a provision whose build stage runs reaches the running stage first, which stops midway
// and ends cancelled before the parent settles; no later stage is dispatched, and the
// stopped stage's work never ran.
func TestACancelOfAProvisionReachesItsRunningStageFirst(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	fault(t, h, "hold_stage", "build")

	r := forge(h, intents, "machine", "provision", "apple/int-9313", "--branch", "INT-9400", "--key", "cli-provision-int-9400", "--no-wait", "-o", "json")
	var parent contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &parent) != nil {
		t.Fatalf("provision: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	build := runningStage(t, h, parent.ID, "build")

	cancelled := forge(h, intents, "operation", "cancel", parent.ID, "--wait", "-o", "json")
	var op contract.Operation
	if cancelled.err != nil || json.Unmarshal([]byte(cancelled.stdout), &op) != nil || op.State != contract.OperationStateCancelled {
		t.Fatalf("forge operation cancel: %v %s\n%s\n%s", cancelled.err, op.State, cancelled.stdout, cancelled.stderr)
	}
	stage := operationByID(t, h, build)
	if stage.State != contract.OperationStateCancelled {
		t.Fatalf("the running build stage ended %s", stage.State)
	}
	if id := childID(operationByID(t, h, parent.ID), "stack"); id != "" {
		t.Fatalf("the stack stage was dispatched after the cancel: %s", id)
	}
	stageJournal, parentJournal := journal(t, h, build), journal(t, h, parent.ID)
	at := func(entries []journalEntry, kind, intent string) int64 {
		for _, e := range entries {
			if e.Kind == kind && (intent == "" || e.Intent == intent) {
				return e.Seq
			}
		}
		return 0
	}
	stageCancel, stageSettled := at(stageJournal, "admitted", "cancel"), at(stageJournal, "settled", "")
	parentCancel, parentSettled := at(parentJournal, "admitted", "cancel"), at(parentJournal, "settled", "")
	if stageCancel == 0 || parentCancel == 0 || stageSettled == 0 || parentSettled == 0 ||
		stageCancel <= parentCancel || stageSettled >= parentSettled {
		t.Fatalf("the cancel did not run bottom-up: parent cancel %d settled %d, stage cancel %d settled %d", parentCancel, parentSettled, stageCancel, stageSettled)
	}
	runs := stageRuns(t, h)
	if runs["build"] != 0 || runs["stack"] != 0 || runs["repositories"] != 1 {
		t.Fatalf("the stages ran %v", runs)
	}
	t.Logf("parent cancel %d, stage cancel %d, stage settled %d, parent settled %d", parentCancel, stageCancel, stageSettled, parentSettled)
}

// submit sends capability with arguments under key as a root Intent, as a client without
// a command for it does, and answers the Operation's ID.
func submit(t *testing.T, h *gates.Harness, key, capability string, arguments map[string]any) string {
	t.Helper()
	digest, err := kernel.DigestOf(arguments)
	if err != nil {
		t.Fatal(err)
	}
	status, data, err := h.Do(http.MethodPost, "/v1/intents", map[string]any{
		"contract_version": contract.ContractVersionV9, "key": key, "capability": capability,
		"schema": schemaIn(t, h, capability), "authority": daemonID(t, h),
		"arguments": arguments, "payload_digest": digest,
	})
	if err != nil || status != http.StatusAccepted {
		t.Fatalf("submit %s: %d %v %s", capability, status, err, data)
	}
	return operationID(t, data)
}

// A create's machine stage makes the machine, and machine.delete.v1, the reconcilable
// write create's undo will name in commit 10, deletes it through the instance's
// provisioner; a second delete of the gone machine fails without deleting anything.
func TestADeleteRemovesTheMachineACreateMade(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	intents := t.TempDir()
	if r := forge(h, intents, "machine", "create", "apple/int-9402", "--branch", "INT-9402", "--key", "create-int-9402"); r.err != nil {
		t.Fatalf("create: %v\n%s", r.err, r.stderr)
	}
	if runs := stageRuns(t, h); runs["machine"] != 1 || runs["stack"] != 1 {
		t.Fatalf("the create ran %v", runs)
	}
	deleted := submit(t, h, "delete-int-9402", "machine.delete.v1", map[string]any{"machine": "apple/int-9402"})
	if state := settled(t, h, deleted); state != string(contract.OperationStateSucceeded) {
		t.Fatalf("the delete ended %s", state)
	}
	again := submit(t, h, "delete-int-9402-again", "machine.delete.v1", map[string]any{"machine": "apple/int-9402"})
	if state := settled(t, h, again); state != string(contract.OperationStateFailed) {
		t.Fatalf("a delete of the gone machine ended %s", state)
	}
	status, data, err := h.ControlDo(http.MethodGet, "/ledger?instance=apple", nil)
	var ledger struct {
		Effects map[string]int `json:"effects"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &ledger) != nil || ledger.Effects["delete"] != 1 {
		t.Fatalf("the ledger: %d %v %s", status, err, data)
	}
}

// machineRows is the machines View's rows by machine, with when each was observed.
func machineRows(t *testing.T, h *gates.Harness) map[string]string {
	t.Helper()
	status, data, err := h.Do(http.MethodGet, "/v1/views/machines", nil)
	var view struct {
		Rows []struct {
			ObservedAt string `json:"observed_at"`
			Current    struct {
				Machine string `json:"machine"`
			} `json:"current"`
		} `json:"rows"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &view) != nil {
		t.Fatalf("the machines View: %d %v %s", status, err, data)
	}
	rows := map[string]string{}
	for _, row := range view.Rows {
		rows[row.Current.Machine] = row.ObservedAt
	}
	return rows
}

// Interface finding 5 of 2026-11-08: after a delete the machines View still listed the
// machine, observed before the delete, while the instance had none. The delete lists its
// instance once the machine is gone, and that listing replaces the instance's rows, so the
// machine leaves the View with the delete's result and the others stay.
func TestADeleteTakesItsMachineOutOfTheMachinesView(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: `fleet:
  local_name: gate
instances:
  - id: apple
    kind: fake
    configuration:
      resources:
        - {name: int-9313, state: running}
        - {name: scratch-9480, state: stopped}
`})
	fleetOnceRead(t, h)
	if rows := machineRows(t, h); rows["fake/scratch-9480"] == "" || rows["fake/int-9313"] == "" {
		t.Fatalf("the machines View before the delete: %v", rows)
	}
	deleted := submit(t, h, "delete-scratch-9480", "machine.delete.v1", map[string]any{"machine": "apple/scratch-9480"})
	if state := settled(t, h, deleted); state != string(contract.OperationStateSucceeded) {
		t.Fatalf("the delete ended %s", state)
	}
	rows := machineRows(t, h)
	if _, listed := rows["fake/scratch-9480"]; listed {
		t.Fatalf("the machines View still lists the deleted machine: %v", rows)
	}
	if rows["fake/int-9313"] == "" {
		t.Fatalf("the delete took the other machine out of the View too: %v", rows)
	}
}

// Finding F44 of the ownership design: a machine has one name for its whole life. A create
// by the bare name int-9403 takes the machine's owner under the name the machines View will
// give it, so when the daemon is killed between two stages and its restart's inventory read
// lists the new machine as apple/int-9403, the next stages act under the same owner rather
// than meeting the machine as unaccounted work, and the create finishes.
func TestACreateKilledBetweenStagesFinishesUnderOneOwnerOnceAReadListsItsMachine(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	fault(t, h, "hold_stage", "companion")
	id := submit(t, h, "create-int-9403", "machine.create.v1", map[string]any{"machine": "int-9403", "branch": "INT-9403"})
	runningStage(t, h, id, "companion")
	h.Kill()
	h.Restart()
	fleetOnceRead(t, h)
	release(t, h)
	if state := settled(t, h, id); state != string(contract.OperationStateSucceeded) {
		data, _ := json.Marshal(operationByID(t, h, id).Result)
		t.Fatalf("the create ended %s: %s", state, data)
	}
}
