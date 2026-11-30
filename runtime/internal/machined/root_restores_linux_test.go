package machined

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func restoreCheckpoint(t *testing.T, r *Registry, machine Machine, disks *diskHostDouble) RootCheckpoint {
	t.Helper()
	source, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("a", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("1", 32), Bytes: source.Root.CapacityBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("2", 64)}
	return source
}

// The real registry and Unix API own intent, peer identity and retries. Physical
// effects are doubled here; byte accuracy and native ownership have other owners.
func TestRootRestoreUnixAPIPreservesBeforeCopyAndReplaysWithoutRewriting(t *testing.T) {
	t.Parallel()
	r, machine, _, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	source := restoreCheckpoint(t, r, machine, disks)
	// Restoration must not apply resource limits retained in an older snapshot.
	machine.Spec.CPUs = 3
	machine.Spec.MemoryMiB = 3072
	spec, err := json.Marshal(machine.Spec)
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(machine)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE machines SET spec=?,record=? WHERE id=?", spec, record, machine.ID); err != nil {
		t.Fatal(err)
	}
	client := registryTestClient(t, r)
	defer client.Close()
	key := strings.Repeat("b", 32)
	review, err := client.ReviewRootRestore(t.Context(), machine.ID, source.ID)
	if err != nil || review.Root != source.Root || disks.checkpointCreates != 1 || disks.restoreCopies != 0 {
		t.Fatal("review changed storage", review, err)
	}
	for _, body := range []string{`{"checkpoint_id":"` + source.ID + `","request_id":"` + key + `","device":"/dev/foreign"}`, `{} {}`, strings.Repeat(" ", 4097)} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/machines/"+machine.ID+"/root-restores", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set(protocolHeader, "1")
		response, err := client.http.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, response.Body)
		_ = response.Body.Close()
		if response.StatusCode != http.StatusBadRequest || disks.restorePrepares != 0 {
			t.Fatal("unsafe payload reached storage", response.StatusCode)
		}
	}
	disks.restoreHook = func(_ string, item RootRestore) {
		items, err := r.RootRestores(t.Context())
		if err != nil || len(items) != 1 || items[0].Stage != "copying" || items[0].ID != item.ID {
			t.Error("copy lacked durable intent", items, err)
		}
		before, err := r.rootCheckpoint(t.Context(), item.PreservationCheckpointID)
		if err != nil || before.Stage != "ready" || before.Root != source.Root || before.SnapshotGUID == source.SnapshotGUID {
			t.Error("copy preceded preservation", before, err)
		}
		if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
			t.Error("restore admitted cold writer", err)
		}
	}
	restored, err := client.RestoreRoot(t.Context(), machine.ID, source.ID, key)
	if err != nil || restored.Stage != "ready" || restored.Machine.Spec != machine.Spec || restored.Root != source.Root || disks.checkpointCreates != 2 || disks.restoreCopies != 1 || len(disks.restoreSources) != 0 {
		t.Fatal(restored, err)
	}
	disks.restoreHook = nil
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); err != nil {
		t.Fatal("completed restore retained writer fence", err)
	}
	replay, err := client.RestoreRoot(t.Context(), machine.ID, source.ID, key)
	if err != nil || !reflect.DeepEqual(restored, replay) || disks.restoreCopies != 1 || disks.checkpointCreates != 2 {
		t.Fatal("lost acknowledgement retry overwrote a later boot", replay, err)
	}
	delete(disks.checkpoints, restored.PreservationCheckpointID)
	if _, err := client.RestoreRoot(t.Context(), machine.ID, source.ID, key); err == nil || disks.restoreCopies != 1 {
		t.Fatal("missing preservation evidence was replaced", err)
	}
}

func TestRootRestoreInterruptionKeepsWriterFenceAcrossManagerDeath(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"restore-prepare", "restore-copy", "restore-cleanup", "publish-copying", "publish-cleanup", "publish-ready"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, machine, host, disks, state := canaryRegistry(t)
			source := restoreCheckpoint(t, r, machine, disks)
			storage, identities := r.storage, r.identities
			if strings.HasPrefix(failure, "publish-") {
				stage := strings.TrimPrefix(failure, "publish-")
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_restore BEFORE UPDATE ON root_restores WHEN NEW.stage='"+stage+"' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
					t.Fatal(err)
				}
			} else {
				disks.fail = failure
			}
			key := strings.Repeat("b", 32)
			if _, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, key, 123); err == nil {
				t.Fatal("uncertain operation acknowledged")
			}
			pending, err := r.RootRestores(t.Context())
			if err != nil || len(pending) != 1 || pending[0].Stage == "ready" {
				t.Fatal(pending, err)
			}
			copyCount := disks.restoreCopies
			if strings.HasPrefix(failure, "publish-") {
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_restore"); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close() }()
			r.storage, r.identities, r.launcher, r.diskHost = storage, identities, host, disks
			if err := r.RecoverDiskPreparations(t.Context()); err != nil {
				t.Fatal(err)
			}
			client := registryTestClient(t, r)
			defer client.Close()
			observed, err := client.ObserveMachines(t.Context())
			if err != nil || len(observed.Machines) != 1 || observed.Machines[0].RootRestore == nil || observed.Machines[0].RootRestore.ID != pending[0].ID || observed.Machines[0].RootRestore.ErrorCode != "root-restore-interrupted" || disks.restoreCopies != copyCount {
				t.Fatal("passive inventory lost or changed restore", observed, err)
			}
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("canary ignored pending restore", err)
			}
			if _, err := r.ReserveBuilderSeal(t.Context(), machine.ID, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("sealing ignored pending restore", err)
			}
			if _, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("destruction ignored pending restore", err)
			}
			if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("restart lost writer fence", err)
			}
			if _, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, strings.Repeat("e", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("different request replaced pending restore", err)
			}
			if _, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("e", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("captured partial root", err)
			}
			if pending[0].Stage == "copying" || pending[0].Stage == "cleanup" {
				if _, err := r.AbandonRootRestore(t.Context(), pending[0].ID, 123); !errors.Is(err, ErrRootRestore) {
					t.Fatal("released uncertain copy fence", err)
				}
			}
			ready, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, key, 123)
			if err != nil || ready.ID != pending[0].ID || ready.Stage != "ready" || ready.Root != source.Root || ready.PreservationCheckpointID != pending[0].PreservationCheckpointID || disks.checkpointCreates != 2 {
				t.Fatal("retry lost original generation", ready, err)
			}
			if (failure == "restore-cleanup" || failure == "publish-ready") && disks.restoreCopies != copyCount {
				t.Fatal("cleanup retry recopied destination")
			}
		})
	}
}

func TestRootRestoreRefusesForeignSourceAndAbandonsOnlyBeforeCopy(t *testing.T) {
	t.Parallel()
	r, machine, _, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	source := restoreCheckpoint(t, r, machine, disks)
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "foreign-checkpoint", strings.Repeat("6", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), other.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	foreign, err := r.CheckpointRoot(t.Context(), other.Machine.ID, strings.Repeat("7", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.RestoreRoot(t.Context(), machine.ID, foreign.ID, strings.Repeat("8", 32), 123); err == nil || disks.restorePrepares != 0 {
		t.Fatal("foreign source reached restoration", err)
	}
	items, err := r.RootRestores(t.Context())
	if err != nil || len(items) != 0 {
		t.Fatal("foreign source retained restore intent", items, err)
	}
	// A matching checkpoint ID cannot hide changed registered volume identity.
	physical := disks.roots[source.Root.ID]
	changed := physical
	changed.GUID = "9999"
	disks.roots[source.Root.ID] = changed
	if _, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, strings.Repeat("b", 32), 123); err == nil || disks.restorePrepares != 0 || disks.restoreCopies != 0 {
		t.Fatal("changed native destination reached copy", err)
	}
	disks.roots[source.Root.ID] = physical
	pending, err := r.RootRestores(t.Context())
	if err != nil || len(pending) != 1 {
		t.Fatal(pending, err)
	}
	if _, err := r.AbandonRootRestore(t.Context(), pending[0].ID, 456); err == nil {
		t.Fatal("other actor abandoned operation")
	}
	abandoned, err := r.AbandonRootRestore(t.Context(), pending[0].ID, 123)
	if err != nil || abandoned.Stage != "abandoned" || disks.restoreCopies != 0 {
		t.Fatal(abandoned, err)
	}
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); err != nil {
		t.Fatal("abandon before copy retained boot fence", err)
	}
}

func TestRootRestoreCopyDoesNotBlockUnrelatedStop(t *testing.T) {
	t.Parallel()
	r, machine, _, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	source := restoreCheckpoint(t, r, machine, disks)
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "restore-peer", strings.Repeat("b", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), other.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), other.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartBootstrapCanary(t.Context(), other.Machine.ID, strings.Repeat("d", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	disks.restoreHook = func(string, RootRestore) { close(entered); <-release }
	done := make(chan error, 1)
	go func() {
		_, err := r.RestoreRoot(t.Context(), machine.ID, source.ID, strings.Repeat("c", 32), 123)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("copy never reached physical boundary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { _, err := r.StopBootstrapCanary(ctx, other.Machine.ID, true, 123); stopped <- err }()
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("copy blocked unrelated stop")
	}
	// Let the deferred release finish the copy before the registry closes.
	go func() { release <- struct{}{} }()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
