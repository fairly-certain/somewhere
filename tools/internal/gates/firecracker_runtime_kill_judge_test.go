package gates_test

// The runtime kill gate's verdicts against recorded snapshots, so the owner's ten minutes are
// not spent finding a fault in the judging (unit L3). Each case passes on the record of a run
// that went right and fails on each way it could go wrong. These run in every go test.

import (
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/contract"
)

const (
	judgedRequest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	otherUnit     = "forge-vm-face0000000000000000000000000028-71c3ff7daef3a721d76c88e8a5681ae4.service"
)

func snapshotOf(pid, state, attempt, invocation string, launches map[string]string) runtimeSnapshot {
	return runtimeSnapshot{
		RuntimePID: pid, State: state, Desired: state, Attempt: attempt, Invocation: invocation,
		Launches:   launches,
		OtherUnits: map[string]string{otherUnit: "inv-other"},
	}
}

func succeeded(restarts int) contract.Operation {
	return contract.Operation{State: contract.OperationStateSucceeded, Restarts: restarts}
}

func expectProblems(t *testing.T, name string, problems []string, want string) {
	t.Helper()
	joined := strings.Join(problems, "; ")
	switch {
	case want == "" && len(problems) != 0:
		t.Errorf("%s: a run that went right fails: %s", name, joined)
	case want != "" && !strings.Contains(joined, want):
		t.Errorf("%s: want a problem naming %q, got %q", name, want, joined)
	}
}

func TestTheRuntimeKillVerdictJudgesRecordedSnapshots(t *testing.T) {
	launched := map[string]string{"l1": judgedRequest}
	before := snapshotOf("4242", "running", "l1", "inv-vm", launched)
	good := snapshotOf("5151", "running", "l1", "inv-vm", launched)
	expectProblems(t, "kill", judgeRuntimeKill(before, good, succeeded(1), judgedRequest), "")

	notDead := good
	notDead.RuntimePID = "4242"
	expectProblems(t, "kill, runtime alive", judgeRuntimeKill(before, notDead, succeeded(1), judgedRequest), "did not die")
	restarted := good
	restarted.Invocation = "inv-new"
	expectProblems(t, "kill, VM restarted", judgeRuntimeKill(before, restarted, succeeded(1), judgedRequest), "invocation")
	lost := good
	lost.Attempt, lost.State = "", "stopped"
	expectProblems(t, "kill, attempt lost", judgeRuntimeKill(before, lost, succeeded(1), judgedRequest), "holds attempt")
	twice := good
	twice.Launches = map[string]string{"l1": judgedRequest, "l2": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	expectProblems(t, "kill, second launch", judgeRuntimeKill(before, twice, succeeded(1), judgedRequest), "new since the kill")
	other := good
	other.OtherUnits = map[string]string{otherUnit: "inv-other-new"}
	expectProblems(t, "kill, another VM restarted", judgeRuntimeKill(before, other, succeeded(1), judgedRequest), "changed its invocation")
	gone := good
	gone.OtherUnits = map[string]string{}
	expectProblems(t, "kill, another VM gone", judgeRuntimeKill(before, gone, succeeded(1), judgedRequest), "no longer active")
}

func TestTheRuntimePauseVerdictJudgesRecordedSnapshots(t *testing.T) {
	before := snapshotOf("4242", "stopped", "", "", map[string]string{})
	good := snapshotOf("4242", "running", "l1", "inv-vm", map[string]string{"l1": judgedRequest})
	expectProblems(t, "pause", judgeRuntimePause(before, good, succeeded(0), judgedRequest), "")
	expectProblems(t, "pause, a restart counted", judgeRuntimePause(before, good, succeeded(1), judgedRequest), "1 restarts")
	twice := good
	twice.Launches = map[string]string{"l1": judgedRequest, "l2": judgedRequest + "x"}
	expectProblems(t, "pause, two launches", judgeRuntimePause(before, twice, succeeded(0), judgedRequest), "2 new launches")
	expectProblems(t, "pause, unknown", judgeRuntimePause(before, good, contract.Operation{State: contract.OperationStateOutcomeUnknown}, judgedRequest), "outcome_unknown")
}

func TestTheVMKillVerdictJudgesRecordedSnapshots(t *testing.T) {
	before := snapshotOf("4242", "running", "l1", "inv-vm", map[string]string{"l1": "cccccccccccccccccccccccccccccccc"})
	killed := snapshotOf("4242", "exited", "l1", "", before.Launches)
	after := snapshotOf("4242", "running", "l2", "inv-vm2", map[string]string{"l1": "cccccccccccccccccccccccccccccccc", "l2": judgedRequest})
	expectProblems(t, "vm", judgeVMKill(before, killed, after, succeeded(0), judgedRequest), "")
	expectProblems(t, "vm, still running", judgeVMKill(before, before, after, succeeded(0), judgedRequest), "still observes")
	none := after
	none.Launches = before.Launches
	expectProblems(t, "vm, no new launch", judgeVMKill(before, killed, none, succeeded(0), judgedRequest), "0 new launches")
}
