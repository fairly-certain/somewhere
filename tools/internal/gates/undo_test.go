package gates_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/fairly-certain/somewhere/tools/internal/gates"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/wait"
)

// ledgerEffects is the fake instance's truth ledger: how many times each effect ran.
func ledgerEffects(t *testing.T, h *gates.Harness) map[string]int {
	t.Helper()
	status, data, err := h.ControlDo(http.MethodGet, "/ledger?instance=apple", nil)
	var ledger struct {
		Effects map[string]int `json:"effects"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &ledger) != nil {
		t.Fatalf("the ledger: %d %v %s", status, err, data)
	}
	return ledger.Effects
}

// forge operation undo through the Rust forged over the fake lifecycle (S15 locally), as
// the Go test of the same name runs it against the Go daemon: the undo of a machine create
// is the delete of the machine it made, which runs under its own Decision and is followed
// to its result with --wait; the create records it as its compensation; and an undo of a
// start, which declares no compensation, is refused no-compensation.
func TestTheCLIsUndoOfACreateDeletesTheMachine(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	// The running machine is unaccounted work until the person adopts it (O5).
	adoptUnaccounted(t, h)
	intents := t.TempDir()
	fleetOnceRead(t, h)

	if r := forge(h, intents, "machine", "create", "int-9402", "--branch", "INT-9402", "--key", "create-int-9402"); r.err != nil {
		t.Fatalf("create: %v\n%s", r.err, r.stderr)
	}
	create := byKey(t, h, "create-int-9402")
	if create.State != contract.OperationStateSucceeded {
		t.Fatalf("the create ended %s", create.State)
	}
	r := forge(h, intents, "operation", "undo", create.ID, "--wait", "-o", "json")
	var reverse contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &reverse) != nil {
		t.Fatalf("undo: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	if deletes := ledgerEffects(t, h)["delete"]; reverse.Capability != "machine.delete.v1" || reverse.State != contract.OperationStateSucceeded || deletes != 1 {
		t.Fatalf("the reverse is %s %s after %d deletions", reverse.Capability, reverse.State, deletes)
	}
	after := operationByID(t, h, create.ID)
	if after.Compensation == nil || *after.Compensation != reverse.ID || after.State != contract.OperationStateSucceeded {
		t.Fatalf("the create records compensation %v and %s", after.Compensation, after.State)
	}
	if again := forge(h, intents, "operation", "undo", create.ID, "-o", "json"); again.err != nil || !strings.Contains(again.stdout, reverse.ID) {
		t.Fatalf("a second undo: %v\n%s\n%s", again.err, again.stdout, again.stderr)
	}
	if deletes := ledgerEffects(t, h)["delete"]; deletes != 1 {
		t.Fatalf("a second undo deleted again: %d deletions", deletes)
	}
	if r := forge(h, intents, "fleet", "wake", "int-9313", "--key", "wake-int-9313"); r.err != nil {
		t.Fatalf("wake: %v\n%s", r.err, r.stderr)
	}
	wake := byKey(t, h, "wake-int-9313")
	refused := forge(h, intents, "operation", "undo", wake.ID, "-o", "json")
	combined := refused.stdout + refused.stderr
	if refused.err == nil || !strings.Contains(combined, "SW_UNDO_NO_COMPENSATION") || !strings.Contains(refused.stdout, `"remaining_effect"`) {
		t.Fatalf("undo of a wake: %v\n%s\n%s", refused.err, refused.stdout, refused.stderr)
	}
}

// forge generations and forge operation abandon through the Rust forged, as the Go test of
// the same name: a create no saved approval covers waits on its Decision's ask, the
// generations View lists it for its principal under its capability with no migration
// needed, and abandoning it records the consequence and ends it failed, after which the
// View lists nothing.
func TestTheCLIsGenerationsListAndAbandonAWaitingCreate(t *testing.T) {
	none := ""
	h := gates.Start(t, gates.Options{Config: lifecycleConfig, Approvals: &none})
	intents := t.TempDir()
	fleetOnceRead(t, h)

	if r := forge(h, intents, "machine", "create", "int-9403", "--branch", "INT-9403", "--key", "create-int-9403", "--no-wait"); r.err != nil {
		t.Fatalf("create: %v\n%s", r.err, r.stderr)
	}
	create := waitingOn(t, h, "create-int-9403")
	var view struct {
		Current struct {
			Registry int64 `json:"registry"`
		} `json:"current"`
		Rows []struct {
			Capability string `json:"capability"`
			Operations []struct {
				ID string `json:"id"`
			} `json:"operations"`
			Migration *json.RawMessage `json:"migration"`
		} `json:"rows"`
	}
	r := forge(h, intents, "generations", "-o", "json")
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &view) != nil || view.Current.Registry == 0 || len(view.Rows) != 1 {
		t.Fatalf("generations: %v\n%s", r.err, r.stdout)
	}
	if row := view.Rows[0]; row.Capability != "machine.create.v1" || len(row.Operations) != 1 || row.Operations[0].ID != create.ID ||
		(row.Migration != nil && string(*row.Migration) != "null") {
		t.Fatalf("the row: %+v", row)
	}
	if r := forge(h, intents, "generations"); r.err != nil || !strings.Contains(r.stdout, "machine.create.v1") || !strings.Contains(r.stdout, create.ID) {
		t.Fatalf("the table: %v\n%s", r.err, r.stdout)
	}
	if r := forge(h, intents, "operation", "abandon", create.ID); r.err == nil {
		t.Fatal("an abandon without a consequence was sent")
	}
	if r := forge(h, intents, "operation", "abandon", create.ID, "--consequence", "Nobody approved int-9403; nothing was made."); r.err != nil {
		t.Fatalf("abandon: %v\n%s", r.err, r.stderr)
	}
	after := operationByID(t, h, create.ID)
	if after.State != contract.OperationStateFailed {
		t.Fatalf("the create is %s", after.State)
	}
	result, _ := json.Marshal(after.Result)
	if !strings.Contains(string(result), "SW_OPERATION_ABANDONED") || !strings.Contains(string(result), "Nobody approved int-9403") {
		t.Fatalf("the result: %s", result)
	}
	view.Rows = nil
	if r := forge(h, intents, "generations", "-o", "json"); r.err != nil || json.Unmarshal([]byte(r.stdout), &view) != nil || len(view.Rows) != 0 {
		t.Fatalf("after the abandon: %v\n%s", r.err, r.stdout)
	}
	if runs := stageRuns(t, h); runs["machine"] != 0 {
		t.Fatalf("an abandoned create ran its stages: %v", runs)
	}
}

// The CLI's install check (forge daemon install's, which changes nothing) refuses the
// optimised Rust forged, a build without the harness feature, against a store whose create
// is in flight under a capability that build does not register, SW_DAEMON_BUILD_PINNED
// naming the Operation; once the create is abandoned through the generations View the same
// build passes (S14 for this machine). The harness home configures only a fake instance,
// which such a build skips, so it registers no machine lifecycle. The subtest names the
// profile: gates day to day, dist, the shipped one, under SOMEWHERE_HARNESS_PROFILE=dist.
func TestTheCLIsInstallCheckRefusesABuildThatCannotRunWhatTheStorePins(t *testing.T) {
	optimised, profile := gates.OptimisedForged(t)
	t.Run("the "+profile+" forged", func(t *testing.T) { installCheckRefusesWhatTheStorePins(t, optimised) })
}

func installCheckRefusesWhatTheStorePins(t *testing.T, forged string) {
	t.Helper()
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	intents := t.TempDir()
	fault(t, h, "hold_stage", "build")

	r := forge(h, intents, "machine", "create", "apple/int-9405", "--branch", "INT-9405", "--key", "create-int-9405", "--no-wait", "-o", "json")
	var create contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &create) != nil {
		t.Fatalf("create: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	runningStage(t, h, create.ID, "build")

	bin, err := cliBinary()
	if err != nil {
		t.Fatalf("build somewhere CLI: %v", err)
	}
	env := cliEnv(h.Home, h.Socket, h.Store, h.State)
	var out, errs bytes.Buffer
	checkErr := runSomewhere(t.Context(), bin, env, &out, &errs, "daemon", "install", "--check-only", "--build", forged)
	combined := out.String() + errs.String()
	if checkErr == nil || !strings.Contains(combined, "SW_DAEMON_BUILD_PINNED") || !strings.Contains(combined, create.ID+" pins machine.create.v1, which this build does not register") {
		t.Fatalf("the install check: err=%v output=%s", checkErr, combined)
	}
	if r := forge(h, intents, "operation", "abandon", create.ID, "--consequence", "int-9405 stays half made; delete it by hand."); r.err != nil {
		t.Fatalf("abandon: %v\n%s", r.err, r.stderr)
	}
	if !wait.ForEvery(10*time.Second, 50*time.Millisecond, func() bool {
		out.Reset()
		errs.Reset()
		checkErr = runSomewhere(t.Context(), bin, env, &out, &errs, "daemon", "install", "--check-only", "--build", forged)
		return checkErr == nil
	}) {
		t.Fatalf("the install check after the abandon: err=%v output=%s", checkErr, out.String()+errs.String())
	}
}

// What commit 9 left: a create cancelled in its build stage owns the cleanup of the machine
// its machine stage booted. Once the interrupted build has settled, the create stops the
// machine through machine.stop.v1, its cleanup child, never deletes it, and ends cancelled
// naming the machine as stopped and incomplete; the undo of that create then deletes it.
func TestACancelledCreateStopsTheMachineItBootedAndItsUndoDeletesIt(t *testing.T) {
	h := gates.Start(t, gates.Options{Config: lifecycleConfig})
	intents := t.TempDir()
	fault(t, h, "hold_stage", "build")

	r := forge(h, intents, "machine", "create", "apple/int-9404", "--branch", "INT-9404", "--key", "create-int-9404", "--no-wait", "-o", "json")
	var create contract.Operation
	if r.err != nil || json.Unmarshal([]byte(r.stdout), &create) != nil {
		t.Fatalf("create: %v\n%s\n%s", r.err, r.stdout, r.stderr)
	}
	runningStage(t, h, create.ID, "build")
	cancelled := forge(h, intents, "operation", "cancel", create.ID, "--wait", "-o", "json")
	var op contract.Operation
	if cancelled.err != nil || json.Unmarshal([]byte(cancelled.stdout), &op) != nil || op.State != contract.OperationStateCancelled {
		t.Fatalf("cancel: %v %s\n%s\n%s", cancelled.err, op.State, cancelled.stdout, cancelled.stderr)
	}
	op = operationByID(t, h, create.ID)
	var result struct {
		Summary string `json:"summary"`
		Machine struct {
			Cleanup struct {
				State      string `json:"state"`
				Incomplete bool   `json:"incomplete"`
			} `json:"cleanup"`
		} `json:"machine"`
	}
	data, _ := json.Marshal(op.Result)
	if json.Unmarshal(data, &result) != nil || result.Summary != "Cancelled in the build stage. int-9404 is stopped and incomplete; undo deletes it." ||
		result.Machine.Cleanup.State != "stopped" || !result.Machine.Cleanup.Incomplete {
		t.Fatalf("the cancelled create's result: %s", data)
	}
	stop := operationByID(t, h, childID(op, "cleanup"))
	if stop.Capability != "machine.stop.v1" || stop.State != contract.OperationStateSucceeded {
		t.Fatalf("the cleanup is %s %s", stop.Capability, stop.State)
	}
	effects := ledgerEffects(t, h)
	if effects["stop"] != 1 || effects["delete"] != 0 || effects["stage.build"] != 0 {
		t.Fatalf("the cancel ran %v", effects)
	}
	undo := forge(h, intents, "operation", "undo", create.ID, "--wait", "-o", "json")
	var reverse contract.Operation
	if undo.err != nil || json.Unmarshal([]byte(undo.stdout), &reverse) != nil || reverse.State != contract.OperationStateSucceeded {
		t.Fatalf("undo: %v\n%s\n%s", undo.err, undo.stdout, undo.stderr)
	}
	arguments, _ := json.Marshal(reverse.Arguments)
	if !strings.Contains(string(arguments), `"force":true`) || !strings.Contains(string(arguments), create.ID) || ledgerEffects(t, h)["delete"] != 1 {
		t.Fatalf("the reverse ran with %s", arguments)
	}
}
