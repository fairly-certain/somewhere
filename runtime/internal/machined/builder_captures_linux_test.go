package machined

import (
	"context"
	"errors"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type captureExitHost struct {
	launchHost
	exit ExitStatus
}

func (h *captureExitHost) ExitStatus(context.Context, LaunchAttempt) (ExitStatus, error) {
	return h.exit, nil
}

// Preparation is a retained input to capture. Its guest transport/recipe has a
// separate owner test; this fixture supplies that prior acknowledgement only.
func stoppedPreparedBuilder(t *testing.T) (*Registry, BuilderSealReservation, *captureExitHost, *launchHostDouble, *diskHostDouble, string) {
	t.Helper()
	r, ordinary, physical, _, _, _, state := networkedCanaryRegistry(t)
	disks := r.diskHost.(*diskHostDouble)
	builder, err := r.DefineBaseBuilder(t.Context(), coldDefinition(ordinary, "capture-builder", strings.Repeat("9", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), builder.Machine.ID, strings.Repeat("b", 32), 123); err != nil {
		t.Fatal(err)
	}
	seal, err := r.ReserveBuilderSeal(t.Context(), builder.Machine.ID, strings.Repeat("c", 32), 123)
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := preparationRecipe(seal, nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	prepared := BuilderSealPreparation{ReservationID: seal.ID, Binding: binding, Stage: "prepared", CreatedAt: now, UpdatedAt: now, Receipt: &GuestPreparationReceipt{Schema: 1, Binding: binding, Clusters: []PreparedCluster{}}}
	if err := r.savePreparation(t.Context(), prepared, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopMachine(t.Context(), seal.Machine.ID, false, 123); err != nil {
		t.Fatal(err)
	}
	host := &captureExitHost{launchHost: physical, exit: ExitStatus{AttemptID: seal.AttemptID, MachineID: seal.Machine.ID, HostBootID: seal.HostBootID, InvocationID: seal.InvocationID, Available: true, Result: "success", Code: "exited", Status: "0"}}
	r.launcher = host
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("1", 32), Bytes: seal.Root.CapacityBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("2", 64)}
	return r, seal, host, physical, disks, state
}

func TestBuilderCaptureUnixRecoveryRetainsOneImmutableCheckpointAndPermanentFence(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"lost-native-reply", "publication"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, seal, host, _, disks, state := stoppedPreparedBuilder(t)
			defer func() { _ = r.Close() }()
			storage, identities := r.storage, r.identities
			client := registryTestClient(t, r)
			defer client.Close()
			for _, body := range []string{`{"device":"/dev/unrelated"}`, `{} {}`, `{}` + strings.Repeat(" ", 4096)} {
				request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/builder-seal-reservations/"+seal.ID+"/capture", strings.NewReader(body))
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
				if response.StatusCode != http.StatusConflict || disks.checkpointCreates != 0 {
					t.Fatal("caller-selected capture parameters reached native storage")
				}
			}
			if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_capture BEFORE INSERT ON builder_seal_captures BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil || disks.checkpointCreates != 0 {
				t.Fatal("native capture preceded committed intent", err)
			}
			cp, err := r.RootCheckpoints(t.Context())
			if err != nil || len(cp) != 0 {
				t.Fatal("failed intent left an orphan checkpoint journal", cp, err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_capture"); err != nil {
				t.Fatal(err)
			}
			disks.checkpointHook = func(checkpoint RootCheckpoint) {
				items, err := r.BuilderSealCaptures(t.Context())
				if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].CheckpointID != checkpoint.ID || items[0].Binding.RootGUID != seal.Root.GUID {
					t.Error("snapshot effect lacked bound capture intent", items, err)
				}
			}
			if failure == "lost-native-reply" {
				disks.fail = "checkpoint"
			} else if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_capture_ready BEFORE UPDATE ON builder_seal_captures WHEN NEW.stage='captured' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil {
				t.Fatal("lost capture outcome was acknowledged")
			}
			items, err := client.BuilderSealCaptures(t.Context())
			if err != nil || len(items) != 1 || items[0].Stage != "planned" || disks.checkpointCreates != 1 {
				t.Fatal("lost capture discarded or replaced its intent", items, err)
			}
			pending := items[0]
			cp, err = client.RootCheckpoints(t.Context())
			if err != nil || len(cp) != 1 || cp[0].ID != pending.CheckpointID || cp[0].Stage != "planned" {
				t.Fatal("partial publication exposed a ready checkpoint", cp, err)
			}
			if _, err := client.CheckpointRoot(t.Context(), seal.Machine.ID, cp[0].RequestID); err == nil {
				t.Fatal("generic checkpoint bypassed the pending seal owner")
			}
			if failure == "publication" {
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_capture_ready"); err != nil {
					t.Fatal(err)
				}
			}
			disks.checkpointHook = nil
			client.Close()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			r, err = OpenRegistry(t.Context(), state)
			if err != nil {
				t.Fatal(err)
			}
			r.storage, r.identities, r.launcher, r.diskHost = storage, identities, host, disks
			client = registryTestClient(t, r)
			defer client.Close()
			for _, stage := range []string{"planned", "captured"} {
				if _, err := client.AbandonBuilderSeal(t.Context(), seal.ID); err == nil {
					t.Fatal("released permanent capture exclusion", stage)
				}
				if _, err := r.StartMachine(t.Context(), seal.Machine.ID, strings.Repeat("e", 32), 123); !errors.Is(err, ErrBuilderSeal) {
					t.Fatal("cold boot crossed capture exclusion", stage, err)
				}
				if _, err := r.StartBootstrapCanary(t.Context(), seal.Machine.ID, strings.Repeat("f", 32), 123, false); !errors.Is(err, ErrBuilderSeal) {
					t.Fatal("canary boot crossed capture exclusion", stage, err)
				}
				if _, err := client.OpenGuestControl(t.Context(), seal.Machine.ID); err == nil {
					t.Fatal("guest control crossed capture exclusion", stage)
				}
				ready, err := client.CaptureBuilderSeal(t.Context(), seal.ID)
				if err != nil || ready.Stage != "captured" || ready.CheckpointID != pending.CheckpointID || ready.Binding != pending.Binding || ready.Filesystem != pending.Filesystem || disks.checkpointCreates != 1 {
					t.Fatal("retry changed the captured generation", ready, err)
				}
				if stage == "captured" {
					replay, err := client.CaptureBuilderSeal(t.Context(), seal.ID)
					if err != nil || !reflect.DeepEqual(ready, replay) {
						t.Fatal("ready replay rewrote the receipt", replay, err)
					}
				}
			}
			for _, table := range []string{"builder_seal_preparations", "builder_seal_reservations", "root_checkpoints"} {
				if _, err := r.db.ExecContext(t.Context(), "DELETE FROM "+table); err == nil {
					t.Fatal("deleted a captured source", table)
				}
			}
			delete(disks.checkpoints, pending.CheckpointID)
			if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil || disks.checkpointCreates != 1 {
				t.Fatal("ready replay recreated a missing immutable snapshot", err)
			}
		})
	}
}

func TestBuilderCaptureRejectsIncompleteOrForeignShutdownEvidenceBeforeSnapshot(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"missing-preparation", "foreign-preparation", "forced", "active", "unknown-native", "unavailable-exit", "signal", "foreign-exit", "unclean-root", "wrong-capacity", "changed-boot"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, seal, host, physical, disks, _ := stoppedPreparedBuilder(t)
			defer func() { _ = r.Close() }()
			var err error
			switch failure {
			case "missing-preparation":
				_, err = r.db.ExecContext(t.Context(), "DELETE FROM builder_seal_preparations")
			case "foreign-preparation":
				_, err = r.db.ExecContext(t.Context(), "UPDATE builder_seal_preparations SET record=json_set(record,'$.binding.root_guid','999','$.receipt.binding.root_guid','999')")
			case "forced", "changed-boot":
				attempt, readErr := r.launchAttempt(t.Context(), seal.AttemptID)
				if readErr != nil {
					t.Fatal(readErr)
				}
				if failure == "forced" {
					attempt.ForcedStop = true
				} else {
					attempt.Process.GuestBootID = "ffffffff-ffff-ffff-ffff-ffffffffffff"
				}
				err = r.saveLaunch(t.Context(), attempt, false)
			case "active":
				physical.processes[seal.AttemptID] = LaunchObservation{PID: 501}
			case "unknown-native":
				physical.failObservation = true
			case "unavailable-exit":
				host.exit.Available = false
			case "signal":
				host.exit.Code, host.exit.Status = "killed", "KILL"
			case "foreign-exit":
				host.exit.InvocationID = strings.Repeat("f", 32)
			case "unclean-root":
				disks.cleanError = errUncleanRoot
			case "wrong-capacity":
				disks.cleanRoot.Bytes += 4096
			}
			if err != nil {
				t.Fatal(err)
			}
			client := registryTestClient(t, r)
			defer client.Close()
			if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil || disks.checkpointCreates != 0 {
				t.Fatal("unsafe source reached snapshot", failure, err)
			}
			items, err := client.BuilderSealCaptures(t.Context())
			if err != nil || len(items) != 0 {
				t.Fatal("unsafe source created permanent capture intent", items, err)
			}
		})
	}
}

func TestBuilderCaptureSlowInspectionAllowsUnrelatedStop(t *testing.T) {
	t.Parallel()
	r, seal, _, _, disks, _ := stoppedPreparedBuilder(t)
	defer func() { _ = r.Close() }()
	machines, err := r.Machines(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var other string
	for _, machine := range machines {
		if machine.ID != seal.Machine.ID {
			other = machine.ID
		}
	}
	if _, err := r.StartMachine(t.Context(), other, strings.Repeat("e", 32), 123); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	disks.cleanHook = func() { close(entered); <-release }
	client := registryTestClient(t, r)
	defer client.Close()
	result := make(chan error, 1)
	go func() { _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); result <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not reach native filesystem inspection")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if _, err := client.StopMachine(ctx, other, false); err != nil {
		t.Error("slow capture prevented an unrelated stop", err)
	}
	once.Do(func() { close(release) })
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}
