package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The real Unix endpoint and SQLite own transfer, interruption and retry. The
// existing physical doubles do not qualify actual VMM or filesystem removal.
func TestStateRetirementUnixDestroysRetainedStateWithoutInventingHistory(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"unconsumed", "capture-incomplete", "pair-unpublished", "checkpoint-unacknowledged", "resume-unprepared", "resume-paused", "resume-maybe-executed", "resume-clock-failed"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer func() { client.Close() }()
			if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32)); err != nil {
				t.Fatal(err)
			}
			snapshot := &snapshotHostDouble{physical: physical, failedCapture: kind == "capture-incomplete"}
			r.snapshots = snapshot
			if kind == "pair-unpublished" {
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_pair_transfer BEFORE INSERT ON saved_generations BEGIN SELECT RAISE(ABORT,'pair unavailable'); END"); err != nil {
					t.Fatal(err)
				}
			}
			if kind == "checkpoint-unacknowledged" {
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_checkpoint_transfer BEFORE UPDATE ON root_checkpoints WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'checkpoint reply lost'); END"); err != nil {
					t.Fatal(err)
				}
			}
			suspendRequest := strings.Repeat("b", 32)
			saved, captureErr := client.SuspendMachine(t.Context(), machine.ID, suspendRequest)
			if kind == "capture-incomplete" || kind == "pair-unpublished" || kind == "checkpoint-unacknowledged" {
				if captureErr == nil {
					t.Fatal("capture fault did not retain unfinished state")
				}
				operations, err := client.Suspensions(t.Context())
				if err != nil || len(operations) != 1 {
					t.Fatal(err)
				}
				saved = operations[0]
			} else if captureErr != nil {
				t.Fatal(captureErr)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER IF EXISTS deny_pair_transfer; DROP TRIGGER IF EXISTS deny_checkpoint_transfer"); err != nil {
				t.Fatal(err)
			}
			restore := &resumeHostDouble{physical: physical, compatibilityError: kind == "resume-unprepared", failRunReply: kind == "resume-maybe-executed", failClockReply: kind == "resume-clock-failed"}
			r.restorer = restore
			resumeRequest := strings.Repeat("c", 32)
			if strings.HasPrefix(kind, "resume-") {
				if kind == "resume-paused" {
					if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_loaded_transfer BEFORE UPDATE ON machine_resumes WHEN NEW.stage='loaded' BEGIN SELECT RAISE(ABORT,'load reply lost'); END"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := client.ResumeMachine(t.Context(), machine.ID, resumeRequest); err == nil {
					t.Fatal("restore fault did not retain pair")
				}
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER IF EXISTS deny_loaded_transfer"); err != nil {
					t.Fatal(err)
				}
			}
			before, err := r.stateRecordBindings(t.Context(), machine.ID)
			if err != nil {
				t.Fatal(err)
			}
			host := &memoryCleanupDouble{}
			host.review = func(resources memoryResources) {
				for _, a := range resources.Attempts {
					if !launchTerminal(a.Stage) {
						t.Error("consumer review preceded retirement", a.Stage)
					}
				}
				state, err := r.stateRetirement(t.Context(), machine.ID)
				if err != nil || state == nil {
					t.Error("native review lacks a durable state owner", err)
					return
				}
				var allocation string
				if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE machine_id=?", machine.ID).Scan(&allocation); err != nil || state.Stage == "held" && allocation != "held" || state.Stage == "inactive" && allocation != "released" {
					t.Error("inactivity and allocation are not paired", state.Stage, allocation, err)
				}
			}
			r.memoryFiles = host
			request := strings.Repeat("d", 32)
			stops := physical.stops
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_state_transfer BEFORE INSERT ON machine_state_retirements BEGIN SELECT RAISE(ABORT,'transfer unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || physical.stops != stops || host.reviews != 0 || host.removals != 0 {
				t.Fatal("effects preceded atomic ownership transfer", err)
			}
			held, err := client.DestructionReservations(t.Context())
			if err != nil || len(held) != 0 {
				t.Fatal("failed transfer leaked destruction fence", held, err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_state_transfer"); err != nil {
				t.Fatal(err)
			}
			reserved, err := client.ReserveMachineDestruction(t.Context(), machine.ID, request)
			if err != nil {
				t.Fatal("retained state did not transfer", err)
			}
			if physical.stops != stops || host.reviews != 0 {
				t.Fatal("logical transfer performed native work")
			}
			if _, err := client.AbandonMachineDestruction(t.Context(), reserved.ID); err == nil {
				t.Fatal("revoked execution became recoverable through abandonment")
			}
			checks, copies, loads, runs := restore.checks, restore.copies, restore.loads, restore.runs
			if strings.HasPrefix(kind, "resume-") {
				if _, err := client.ResumeMachine(t.Context(), machine.ID, resumeRequest); err == nil {
					t.Fatal("pending restore replay crossed revocation")
				}
			}
			replay, err := client.SuspendMachine(t.Context(), machine.ID, suspendRequest)
			if saved.Stage == "ready" {
				if err != nil || !reflect.DeepEqual(replay, saved) {
					t.Fatal("historical pair replay changed", err)
				}
			} else if err == nil {
				t.Fatal("pending capture replay crossed revocation")
			}
			if _, err := client.AbandonSuspension(t.Context(), saved.ID); err == nil {
				t.Fatal("source resumed after revocation")
			}
			if restore.checks != checks || restore.copies != copies || restore.loads != loads || restore.runs != runs {
				t.Fatal("revoked request performed restore effects")
			}
			if _, err := r.memoryCleanupResources(t.Context(), machine.ID); err == nil {
				t.Fatal("held transfer certified inactive consumers")
			}
			observed, err := client.ObserveMachines(t.Context())
			if err != nil || len(observed.Machines) != 1 || observed.Machines[0].State != "destroying" || observed.Machines[0].Desired != "destroyed" {
				t.Fatal("saved recovery hid destruction ownership", observed, err)
			}
			if kind == "resume-maybe-executed" {
				refusal := &refusingStateReview{memoryCleanupDouble: host, refuse: true}
				r.memoryFiles = refusal
				if _, err := client.RetireMachineProcesses(t.Context(), reserved.ID, request, true); err == nil {
					t.Fatal("native consumer refusal released state")
				}
				process, err := client.ProcessRetirements(t.Context())
				if err != nil || len(process) != 1 || process[0].Stage != "inactive" {
					t.Fatal("native refusal lost process proof", err)
				}
				reviews := host.reviews
				if _, err := client.CleanupMachineFiles(t.Context(), process[0].ID, request); err == nil || host.reviews != reviews || host.removals != 0 {
					t.Fatal("direct cleanup bypassed incomplete state retirement", err)
				}
				state, err := r.stateRetirement(t.Context(), machine.ID)
				if err != nil || state == nil || state.Stage != "held" || state.ErrorCode != "saved-state-retirement-incomplete" {
					t.Fatal("native refusal was not retained", err)
				}
				r.memoryFiles = host
			}
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_state_inactive BEFORE UPDATE ON machine_state_retirements WHEN NEW.stage='inactive' BEGIN SELECT RAISE(ABORT,'inactive reply unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || host.removals != 0 {
				t.Fatal("memory deleted before inactivity transfer committed", err)
			}
			var allocation string
			if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE machine_id=?", machine.ID).Scan(&allocation); err != nil || allocation != "held" {
				t.Fatal("failed inactivity transfer released RAM exclusion", allocation, err)
			}
			after, err := r.stateRecordBindings(t.Context(), machine.ID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatal("process retirement rewrote recovery history", err)
			}
			storage, identities, disks, resolver := r.storage, r.identities, r.diskHost, r.resolver
			client.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), directory)
			if err != nil {
				t.Fatal(err)
			}
			r.storage, r.identities, r.diskHost, r.resolver = storage, identities, disks, resolver
			r.launcher, r.network, r.networkServices, r.firewall, r.snapshots, r.restorer, r.memoryFiles = physical, network, dns, firewall, snapshot, restore, host
			client = registryTestClient(t, r)
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_state_inactive"); err != nil {
				t.Fatal(err)
			}
			host.lostReply = true
			if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err == nil || host.removals != 1 {
				t.Fatal("lost removal reply became terminal success", err)
			}
			if err := r.db.QueryRowContext(t.Context(), "SELECT state FROM machine_suspension_allocations WHERE machine_id=?", machine.ID).Scan(&allocation); err != nil || allocation != "released" {
				t.Fatal("inactive receipt did not release RAM exclusion", allocation, err)
			}
			completed, err := client.DestroyMachine(t.Context(), machine.ID, request, true)
			if err != nil || completed.Retirement.Machine.ID != machine.ID {
				t.Fatal("original destruction did not recover", err)
			}
			after, err = r.stateRecordBindings(t.Context(), machine.ID)
			if err != nil || !reflect.DeepEqual(after, before) {
				t.Fatal("destruction fabricated or erased saved-state history", err)
			}
			if kind == "resume-maybe-executed" {
				original, err := r.hostIdentity(t.Context(), machine.ID)
				if err != nil {
					t.Fatal(err)
				}
				replacement, err := client.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("9", 32), Spec: machine.Spec})
				if err != nil {
					t.Fatal(err)
				}
				identity, err := client.PrepareHostIdentity(t.Context(), replacement.Machine.ID)
				if err != nil || identity.UID != original.UID || identity.GID != original.GID {
					t.Fatal("replacement did not reuse released identity", identity, err)
				}
			}
			reviews, removals := host.reviews, host.removals
			if _, err := client.DestroyMachine(t.Context(), machine.ID, request, true); err != nil || host.reviews != reviews || host.removals != removals {
				t.Fatal("terminal replay reached memory owner", err)
			}
		})
	}
}

type retiringCaptureHost struct {
	*snapshotHostDouble
	entered, canceled, release chan struct{}
}

func (h *retiringCaptureHost) Capture(ctx context.Context, _ LaunchAttempt, _ MemoryCapture, _ []LaunchAttempt) (SnapshotArtifacts, error) {
	close(h.entered)
	<-ctx.Done()
	close(h.canceled)
	<-h.release
	return SnapshotArtifacts{}, ctx.Err()
}

func TestStateRetirementWaitsForNativeOwnerAndItsFailureAcknowledgement(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	host := &retiringCaptureHost{snapshotHostDouble: &snapshotHostDouble{physical: physical}, entered: make(chan struct{}), canceled: make(chan struct{}), release: make(chan struct{})}
	r.snapshots = host
	captureCtx, cancelCapture := context.WithCancel(t.Context())
	defer cancelCapture()
	captured := make(chan error, 1)
	go func() {
		_, err := r.SuspendMachine(captureCtx, machine.ID, strings.Repeat("b", 32), 123)
		captured <- err
	}()
	released, joined := false, false
	defer func() {
		cancelCapture()
		if !released {
			close(host.release)
		}
		if !joined {
			_ = <-captured
		}
	}()
	select {
	case <-host.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not enter native work")
	}
	retired := make(chan error, 1)
	go func() {
		_, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("c", 32), 123)
		retired <- err
	}()
	cancelCapture()
	select {
	case <-host.canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not observe its own cancellation")
	}
	select {
	case err := <-retired:
		t.Fatal("destruction crossed active native cleanup", err)
	case <-time.After(100 * time.Millisecond):
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_destruction_reservations").Scan(&count); err != nil || count != 0 {
		t.Fatal("transfer preceded complete native owner return", count, err)
	}
	close(host.release)
	released = true
	if err := <-captured; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	joined = true
	if err := <-retired; err != nil {
		t.Fatal("drained capture could not transfer", err)
	}
	ops, err := r.Suspensions(t.Context())
	if err != nil || len(ops) != 1 || ops[0].ErrorCode != "machine-suspension-incomplete" {
		t.Fatal("transfer overtook final recovery acknowledgement", err)
	}
	item, err := r.stateRetirement(t.Context(), machine.ID)
	if err != nil || item == nil || r.verifyStateRetirement(t.Context(), *item) != nil {
		t.Fatal("transfer did not bind final acknowledgement", err)
	}
}

func TestStateRetirementRefusesRetainedDiskRecoveryBeforeRevocation(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	source := restoreCheckpoint(t, r, machine, r.diskHost.(*diskHostDouble))
	if _, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, strings.Repeat("f", 32), 123); err != nil {
		t.Fatal("retained rollback fixture", err)
	}
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	saved, err := r.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	host := &memoryCleanupDouble{}
	r.memoryFiles = host
	if _, err := r.DestroyMachine(t.Context(), machine.ID, strings.Repeat("e", 32), 123, true); err == nil {
		t.Fatal("destruction revoked state with a retained disk recovery owner")
	}
	held, err := r.DestructionReservations(t.Context())
	if err != nil || len(held) != 0 || host.reviews != 0 || host.removals != 0 {
		t.Fatal("foreign retention discovered after irreversible ownership transfer", err)
	}
	if err := r.suspensionBusy(t.Context(), machine.ID, saved.ID); err != nil {
		t.Fatal("foreign retention failure released saved state", err)
	}
}

func TestStateRetirementBindsHistoryBeforeAnyProcessEffect(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	r.snapshots = &snapshotHostDouble{physical: physical}
	saved, err := r.SuspendMachine(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	r.restorer = &resumeHostDouble{physical: physical, failRunReply: true}
	if _, err := r.ResumeMachine(t.Context(), machine.ID, strings.Repeat("d", 32), 123); err == nil {
		t.Fatal("live consumer fixture did not retain uncertain execution")
	}
	r.memoryFiles = &memoryCleanupDouble{}
	held, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("c", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE machine_suspensions SET record=json_set(record,'$.error_code','machine-suspension-incomplete') WHERE id=?", saved.ID); err != nil {
		t.Fatal(err)
	}
	stops := physical.stops
	if _, err := r.RetireMachineProcesses(t.Context(), held.ID, strings.Repeat("c", 32), 123, true); err == nil || physical.stops != stops {
		t.Fatal("changed recovery journal reached native effects", err)
	}
}

type refusingStateReview struct {
	*memoryCleanupDouble
	refuse bool
}

func (h *refusingStateReview) Review(ctx context.Context, resources memoryResources) ([]MemoryCleanupSet, error) {
	sets, err := h.memoryCleanupDouble.Review(ctx, resources)
	if err != nil {
		return nil, err
	}
	if h.refuse {
		return nil, errors.New("native consumer identity is still active")
	}
	return sets, nil
}
