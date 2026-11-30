package machined

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestBuilderStorageRootOnlyAndDeadInitializationBootKeepTheirOwnedPlan(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"root-only", "lost-initialization-ack", "reused-guest-boot"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			rootOnly := scenario == "root-only"
			r, source, physical, _, _, _, directory := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			failed, contacts, count := false, 0, 1
			q := BuilderStorageRequest{RequestID: strings.Repeat("b", 32), Spec: source.Spec}
			q.Spec.Name = "recover-builder"
			if !rootOnly {
				count = 3
				q.Data = []BuilderStorageDisk{{Key: "containers", CapacityBytes: 32 << 20}, {Key: "database", CapacityBytes: 32 << 20}}
			}
			if scenario == "lost-initialization-ack" {
				if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_initialization_ack BEFORE UPDATE ON builder_storage WHEN NEW.stage='rebooting' BEGIN SELECT RAISE(ABORT,'initialization acknowledgement lost');END"); err != nil {
					t.Fatal(err)
				}
			}
			r.launcher = copiedIdentityGuestHost(t, completeRestoreLaunch{physical}, directory, &failed, &contacts, count)
			if scenario == "reused-guest-boot" {
				r.launcher = copiedIdentityGuestHost(t, physical, directory, &failed, &contacts, count)
			}
			client := registryTestClient(t, r)
			defer client.Close()
			if scenario == "lost-initialization-ack" {
				if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
					t.Fatal("lost initialization acknowledgement reported ready")
				}
				items, err := client.BuilderStorages(t.Context())
				if err != nil || len(items) != 1 || items[0].Stage != "initializing" || len(items[0].Boots) != 1 || items[0].Boots[0].Receipt != nil {
					t.Fatal("uncertain initialization lost its boot and format intent", items, err)
				}
				physical.mu.Lock()
				delete(physical.processes, items[0].Boots[0].AttemptID)
				physical.mu.Unlock()
				if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_initialization_ack"); err != nil {
					t.Fatal(err)
				}
			}
			ready, err := client.CreateBuilderStorage(t.Context(), q)
			if scenario == "reused-guest-boot" {
				if err == nil {
					t.Fatal("same guest boot was accepted as cold mount verification")
				}
				return
			}
			if err != nil || ready.Stage != "ready" || len(ready.VolumeIDs) != count || len(ready.Filesystems) != count-1 {
				t.Fatal("builder did not complete its selected storage shape", ready.Stage, err)
			}
			if rootOnly {
				volumes, err := r.dataVolumes(t.Context(), ready.Machine.ID)
				if err != nil || len(volumes) != 0 || len(ready.Boots) != 2 {
					t.Fatal("root-only builder invented data allocations or skipped a cold boot", volumes, err)
				}
			} else if len(ready.Boots) != 3 || ready.Boots[0].Receipt != nil || ready.Boots[1].Receipt == nil || ready.Boots[2].Receipt == nil || ready.Boots[0].AttemptID == ready.Boots[1].AttemptID {
				t.Fatal("dead initialization boot was replayed or its history lost", ready.Boots)
			}
		})
	}
}

type pausedBuilderStorageHost struct {
	launchHost
	boundary  string
	entered   chan struct{}
	cancelled chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (h *pausedBuilderStorageHost) StorageSerials(ctx context.Context, a LaunchAttempt) ([]string, error) {
	if h.boundary != "serial-observation" {
		return h.launchHost.StorageSerials(ctx, a)
	}
	h.once.Do(func() { close(h.entered) })
	<-ctx.Done()
	close(h.cancelled)
	<-h.release
	return nil, ctx.Err()
}

func (h *pausedBuilderStorageHost) Observe(ctx context.Context, a LaunchAttempt) (LaunchObservation, error) {
	p, err := h.launchHost.Observe(ctx, a)
	if h.boundary == "before-control" && a.Plan.Spec.Purpose == BaseBuilderPurpose && a.Mode == portableRestoreMode && err == nil && p.ControlReady {
		p.ControlReady = false
		h.once.Do(func() { close(h.entered) })
	}
	return p, err
}

func awaitBuilderBoundary(t *testing.T, channel <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-channel:
	case <-time.After(5 * time.Second):
		t.Fatal("builder boundary did not complete", label)
	}
}

func TestBuilderStorageDestructionCancelsItsWorkerAndWaitsForFinalAcknowledgement(t *testing.T) {
	t.Parallel()
	for _, boundary := range []string{"serial-observation", "before-control"} {
		t.Run(boundary, func(t *testing.T) {
			t.Parallel()
			r, source, physical, _, _, _, directory := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			failed, contacts := false, 0
			host := &pausedBuilderStorageHost{launchHost: completeRestoreGuestHost(t, completeRestoreLaunch{physical}, directory, &failed, &contacts), boundary: boundary, entered: make(chan struct{}), cancelled: make(chan struct{}), release: make(chan struct{})}
			r.launcher = host
			client := registryTestClient(t, r)
			defer client.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			defer func() {
				select {
				case <-host.release:
				default:
					close(host.release)
				}
			}()
			q := BuilderStorageRequest{RequestID: strings.Repeat("a", 32), Spec: source.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
			q.Spec.Name = "cancel-builder"
			created := make(chan error, 1)
			go func() { _, err := client.CreateBuilderStorage(ctx, q); created <- err }()
			awaitBuilderBoundary(t, host.entered, "active bootstrap")
			other, err := client.StartMachine(ctx, source.ID, strings.Repeat("f", 32))
			if err != nil || other.Stage != "running" {
				t.Fatal("builder preparation blocked an unrelated cold start", other.Stage, err)
			}
			items, err := client.BuilderStorages(ctx)
			if err != nil || len(items) != 1 || items[0].Stage != "initializing" {
				t.Fatal("active builder intent missing", items, err)
			}
			machine := items[0].Machine.ID
			destroyed := make(chan error, 1)
			go func() {
				_, err := client.DestroyMachine(ctx, machine, strings.Repeat("b", 32), false)
				destroyed <- err
			}()
			if boundary == "serial-observation" {
				awaitBuilderBoundary(t, host.cancelled, "worker cancellation")
				var held int
				if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_destruction_reservations WHERE machine_id=?", machine).Scan(&held); err != nil || held != 0 {
					t.Fatal("destruction snapshot preceded final worker acknowledgement", held, err)
				}
				close(host.release)
			}
			select {
			case err := <-created:
				if err == nil {
					t.Fatal("cancelled builder reported ready")
				}
			case <-ctx.Done():
				t.Fatal("cancelled builder did not acknowledge", ctx.Err())
			}
			select {
			case err := <-destroyed:
				if err != nil {
					t.Fatal("owned partial builder could not retire", err)
				}
			case <-ctx.Done():
				t.Fatal("destruction did not finish", ctx.Err())
			}
			if _, err := client.CreateBuilderStorage(ctx, q); err == nil {
				t.Fatal("retired incomplete request recreated its builder")
			}
			observation, err := physical.Observe(ctx, other)
			if err != nil || observation.Inactive || observation.InvocationID != other.Process.InvocationID || observation.GuestBootID != other.Process.GuestBootID {
				t.Fatal("builder destruction changed an unrelated running guest", observation, err)
			}
		})
	}
}
