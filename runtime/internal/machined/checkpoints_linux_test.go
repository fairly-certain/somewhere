package machined

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestRootCheckpointUnixAPIReservesBeforeEffectsAndReplaysImmutableGeneration(t *testing.T) {
	t.Parallel()
	r, machine, host, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	key := strings.Repeat("c", 32)
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("b", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckpointRoot(t.Context(), machine.ID, key); err == nil || disks.checkpointCreates != 0 {
		t.Fatal("captured a machine with an active writer", err)
	}
	if _, err := r.StopBootstrapCanary(t.Context(), machine.ID, false, 123); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{`{"request_id":"` + key + `","device":"/dev/unrelated"}`, `{"request_id":"` + key + `"}{}`, `{"request_id":"` + key + `"}` + strings.Repeat(" ", 4096)} {
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://forge/v1/machines/"+machine.ID+"/root-checkpoints", strings.NewReader(body))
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
		if response.StatusCode != http.StatusBadRequest || disks.checkpointCreates != 0 {
			t.Fatal("unsafe checkpoint payload reached capture", response.StatusCode)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_checkpoint BEFORE INSERT ON root_checkpoints BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckpointRoot(t.Context(), machine.ID, key); err == nil || disks.checkpointCreates != 0 {
		t.Fatal("effect preceded committed intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_checkpoint"); err != nil {
		t.Fatal(err)
	}
	disks.checkpointHook = func(item RootCheckpoint) {
		items, err := r.RootCheckpoints(t.Context())
		if err != nil || len(items) != 1 || items[0].ID != item.ID || items[0].Stage != "planned" || items[0].ActorUID != uint32(os.Getuid()) || items[0].Root.GUID != item.Root.GUID {
			t.Error("snapshot effect lacked source-bound intent", items, err)
		}
		if _, _, _, err := r.reserveColdBoot(t.Context(), machine, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
			t.Error("pending snapshot admitted a writer", err)
		}
	}
	created, err := client.CheckpointRoot(t.Context(), machine.ID, key)
	if err != nil || created.Stage != "ready" || created.Root.MachineID != machine.ID || created.Machine.Spec != machine.Spec || created.SnapshotGUID != "5001" || disks.checkpointCreates != 1 {
		t.Fatal(created, err)
	}
	disks.checkpointHook = nil
	if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("e", 32), 123, false); err != nil {
		t.Fatal("published checkpoint did not release writer exclusion", err)
	}
	replayed, err := client.CheckpointRoot(t.Context(), machine.ID, key)
	if err != nil || !reflect.DeepEqual(created, replayed) || disks.checkpointCreates != 1 || host.activations != 2 {
		t.Fatal("retry retargeted a later boot or recaptured data", replayed, err)
	}
	items, err := client.RootCheckpoints(t.Context())
	if err != nil || len(items) != 1 || items[0].ID != created.ID {
		t.Fatal(items, err)
	}
	delete(disks.checkpoints, created.ID)
	if _, err := client.CheckpointRoot(t.Context(), machine.ID, key); err == nil || disks.checkpointCreates != 1 {
		t.Fatal("missing published snapshot was recreated", err)
	}
}

func TestRootCheckpointInterruptedEffectsAndPublicationRetainWriterExclusion(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"effect", "publication"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, machine, host, disks, state := canaryRegistry(t)
			storage, identities := r.storage, r.identities
			if failure == "effect" {
				disks.fail = "checkpoint"
			} else if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_ready BEFORE UPDATE ON root_checkpoints WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
				t.Fatal(err)
			}
			key := strings.Repeat("c", 32)
			if _, err := r.CheckpointRoot(t.Context(), machine.ID, key, 123); err == nil {
				t.Fatal("lost snapshot result was acknowledged")
			}
			items, err := r.RootCheckpoints(t.Context())
			if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].SnapshotGUID != "" || disks.checkpointCreates != 1 {
				t.Fatal(items, err)
			}
			id := items[0].ID
			client := registryTestClient(t, r)
			observed, err := client.ObserveMachines(t.Context())
			client.Close()
			if err != nil || len(observed.Machines) != 1 || observed.Machines[0].State != "stopped" || observed.Machines[0].RootCheckpoint == nil || observed.Machines[0].RootCheckpoint.ID != id || observed.Machines[0].RootCheckpoint.Stage != "planned" || disks.checkpointCreates != 1 {
				t.Fatal("passive inventory hid or changed the pending disk operation", observed, err)
			}
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("canary path ignored snapshot reservation", err)
			}
			if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("d", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("cold path ignored snapshot reservation", err)
			}
			if failure == "publication" {
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_ready"); err != nil {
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
			if _, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("e", 32), 123); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("another request replaced the retained capture", err)
			}
			ready, err := r.CheckpointRoot(t.Context(), machine.ID, key, 123)
			if err != nil || ready.ID != id || ready.SnapshotGUID != "5001" || ready.Stage != "ready" || disks.checkpointCreates != 1 {
				t.Fatal("recovery allocated another generation", ready, err)
			}
			if _, err := r.db.ExecContext(t.Context(), "DELETE FROM root_disks WHERE machine_id=?", machine.ID); err == nil {
				t.Fatal("deleted a root retained by a checkpoint")
			}
		})
	}
}

func TestPendingCheckpointRechecksSourceBeforeAcknowledgingLostCapture(t *testing.T) {
	t.Parallel()
	for _, damage := range []string{"artifact-binding", "sealed-volume"} {
		t.Run(damage, func(t *testing.T) {
			t.Parallel()
			r, machine, _, disks, _ := canaryRegistry(t)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			request := strings.Repeat("c", 32)
			disks.fail = "checkpoint"
			if _, err := client.CheckpointRoot(t.Context(), machine.ID, request); err == nil {
				t.Fatal("lost capture acknowledgement reported success")
			}
			items, err := client.RootCheckpoints(t.Context())
			if err != nil || len(items) != 1 || items[0].Stage != "planned" || disks.checkpointCreates != 1 {
				t.Fatal("missing durable capture intent", items, err)
			}
			pending := items[0]
			template, err := r.imageTemplate(t.Context(), pending.Root.StoreID, machine.Spec.ImageSHA256)
			if err != nil || template == nil {
				t.Fatal(template, err)
			}
			original := *template
			physical := disks.templates[template.ID]
			switch damage {
			case "artifact-binding":
				template.Source.SHA256 = strings.Repeat("f", 64)
				if err := r.saveTemplate(t.Context(), template); err != nil {
					t.Fatal(err)
				}
			case "sealed-volume":
				replacement := physical
				replacement.GUID = "9999"
				disks.templates[template.ID] = replacement
			}
			captureCalls := 0
			disks.checkpointHook = func(RootCheckpoint) { captureCalls++ }
			if _, err := client.CheckpointRoot(t.Context(), machine.ID, request); err == nil {
				t.Fatal("checkpoint retry accepted damaged source lineage")
			}
			items, err = client.RootCheckpoints(t.Context())
			if err != nil || len(items) != 1 || items[0].ID != pending.ID || items[0].Stage != "planned" || items[0].SnapshotGUID != "" || captureCalls != 0 {
				t.Fatal("source failure reached capture or released its intent", items, captureCalls, err)
			}
			if _, err := r.StartBootstrapCanary(t.Context(), machine.ID, strings.Repeat("d", 32), 123, false); !errors.Is(err, ErrLaunchConflict) {
				t.Fatal("damaged pending capture lost its writer exclusion", err)
			}
			if err := r.saveTemplate(t.Context(), &original); err != nil {
				t.Fatal(err)
			}
			disks.templates[template.ID] = physical
			ready, err := client.CheckpointRoot(t.Context(), machine.ID, request)
			if err != nil || ready.ID != pending.ID || ready.Stage != "ready" || ready.SnapshotGUID != "5001" || disks.checkpointCreates != 1 || captureCalls != 1 {
				t.Fatal("restored source did not recover the original snapshot", ready, captureCalls, err)
			}
			// A published checkpoint is independent of later source observations.
			// Reading it cannot start depending on the current mutable root again.
			delete(disks.templates, template.ID)
			replayed, err := client.CheckpointRoot(t.Context(), machine.ID, request)
			if err != nil || !reflect.DeepEqual(ready, replayed) || captureCalls != 1 {
				t.Fatal("ready checkpoint was retargeted to its source", replayed, err)
			}
		})
	}
}

func TestRootCheckpointNativeWaitDoesNotHoldLifecycleStopLock(t *testing.T) {
	t.Parallel()
	r, machine, host, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "checkpoint-peer", strings.Repeat("b", 32)), 123)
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
	entered, release := make(chan struct{}), make(chan struct{}, 1)
	defer close(release)
	disks.checkpointHook = func(RootCheckpoint) { close(entered); <-release }
	done := make(chan error, 1)
	go func() { _, err := r.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("c", 32), 123); done <- err }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not reach its native boundary")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	stopped := make(chan error, 1)
	go func() { _, err := r.StopBootstrapCanary(ctx, other.Machine.ID, true, 123); stopped <- err }()
	select {
	case err := <-stopped:
		if err != nil || host.stops != 1 {
			t.Fatal("unrelated force stop failed", err)
		}
	case <-ctx.Done():
		t.Fatal("native capture blocked an unrelated force stop", ctx.Err())
	}
	// Send, rather than close, so cleanup can release a failed assertion too.
	release <- struct{}{}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
