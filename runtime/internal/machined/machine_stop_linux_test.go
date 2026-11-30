package machined

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func stopRefusal(t *testing.T, err error, code, step, detail string) {
	t.Helper()
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Code != code || refusal.Step != step || !strings.Contains(refusal.Detail, detail) {
		t.Fatalf("stop refusal = %#v (%v), want %s at step %s naming %q", refusal, err, code, step, detail)
	}
}

// F70: a planned wake left by a failed preflight answered launch-record-failed.
// A stop now releases it, the machine stays suspended, and a later wake
// reserves afresh with the same request.
func TestMachineStopReleasesAPlannedWakeAndLetsTheMachineWakeAgain(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("1", 32)); err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	suspended, err := client.SuspendMachine(t.Context(), machine.ID, strings.Repeat("2", 32))
	if err != nil {
		t.Fatal(err)
	}
	host := &resumeHostDouble{physical: physical, compatibilityError: true}
	r.restorer = host
	request := strings.Repeat("3", 32)
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil {
		t.Fatal("an incompatible wake completed")
	}
	resumes, err := client.Resumes(t.Context())
	if err != nil || len(resumes) != 1 || resumes[0].Stage != "planned" {
		t.Fatal("the failed wake did not stay planned", resumes, err)
	}
	wake := resumes[0].AttemptID

	stopped, err := client.StopMachine(t.Context(), machine.ID, false)
	if err != nil || stopped.Launch == nil || stopped.Launch.ID != wake || stopped.Launch.Stage != "stopped" {
		t.Fatal("stop did not release the planned wake", stopped, err)
	}
	attempts, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range attempts {
		if attempt.MachineID == machine.ID && !launchTerminal(attempt.Stage) {
			t.Fatal("a released wake still commits memory", attempt.ID, attempt.Stage)
		}
	}
	if held, err := r.heldSuspension(t.Context(), machine.ID); err != nil || held != suspended.ID {
		t.Fatal("releasing the wake changed the suspended state", held, err)
	}
	_, err = client.StopMachine(t.Context(), machine.ID, false)
	stopRefusal(t, err, "machine-suspended", "suspension", "is suspended as generation "+suspended.ID+" and is not running")

	host.compatibilityError = false
	if _, err := client.ResumeMachine(t.Context(), machine.ID, request); err == nil || !strings.Contains(err.Error(), "launch attempt "+wake+" is stopped") {
		t.Fatal("the released wake's request revived its stopped launch", err)
	}
	resumed, err := client.ResumeMachine(t.Context(), machine.ID, strings.Repeat("4", 32))
	if err != nil || resumed.Stage != "ready" || resumed.AttemptID == wake {
		t.Fatal("the machine did not wake afresh after its planned wake was released", resumed, err)
	}
	resumes, err = client.Resumes(t.Context())
	if err != nil || len(resumes) != 1 || resumes[0].ID != resumed.ID {
		t.Fatal("the released wake was not replaced", resumes, err)
	}
}

// F70: a builder that a failed builder-storage operation left running answered
// a bare launch-conflict. A stop now releases it unless an operation owns it.
func TestMachineStopReleasesAnAbandonedBuilderButNotAnOwnedOne(t *testing.T) {
	t.Parallel()
	r, source, physical, _, _, _, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	failed, contacts := false, 0
	q := BuilderStorageRequest{RequestID: strings.Repeat("b", 32), Spec: source.Spec}
	q.Spec.Name = "abandoned-builder"
	q.Data = []BuilderStorageDisk{{Key: "containers", CapacityBytes: 32 << 20}, {Key: "database", CapacityBytes: 32 << 20}}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_initialization_ack BEFORE UPDATE ON builder_storage WHEN NEW.stage='rebooting' BEGIN SELECT RAISE(ABORT,'initialization acknowledgement lost');END"); err != nil {
		t.Fatal(err)
	}
	r.launcher = copiedIdentityGuestHost(t, completeRestoreLaunch{physical}, directory, &failed, &contacts, 3)
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("lost initialization acknowledgement reported ready")
	}
	items, err := client.BuilderStorages(t.Context())
	if err != nil || len(items) != 1 || len(items[0].Boots) != 1 {
		t.Fatal(items, err)
	}
	builder, boot := items[0].Machine.ID, items[0].Boots[0].AttemptID
	live, err := r.launchAttempt(t.Context(), boot)
	if err != nil || live.Mode != portableRestoreMode || launchTerminal(live.Stage) {
		t.Fatal("the failed operation did not leave its builder running", live.Mode, live.Stage, err)
	}

	owned := r.tryMachineState(builder)
	if owned == nil {
		t.Fatal("no operation should own the abandoned builder")
	}
	_, err = client.StopMachine(t.Context(), builder, false)
	owned()
	stopRefusal(t, err, "launch-conflict", "operation", "a runtime operation owns machine "+builder)

	// The abandoned guest does not answer a graceful stop, so its unit stops.
	silent := &silentGuest{launchHost: r.launcher}
	r.launcher = silent
	stopped, err := client.StopMachine(t.Context(), builder, false)
	if err != nil || stopped.Launch == nil || stopped.Launch.ID != boot || stopped.Launch.Stage != "stopped" || !stopped.Launch.ForcedStop {
		t.Fatal("stop did not release the abandoned builder through its unit", stopped, err)
	}
	if silent.graceful != 1 || silent.unit != 1 {
		t.Fatal("release did not try the guest before the unit", silent.graceful, silent.unit)
	}
}

type silentGuest struct {
	launchHost
	graceful, unit int
}

func (h *silentGuest) Stop(ctx context.Context, attempt LaunchAttempt, force bool) error {
	if !force {
		h.graceful++
		return errors.New("guest control is not ready for graceful stop")
	}
	h.unit++
	return h.launchHost.Stop(ctx, attempt, true)
}
