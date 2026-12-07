package machined

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func (h *diskHostDouble) CreateStorageSnapshot(_ context.Context, _ StoragePool, p DiskGeneration, index int) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.storageSnapshotHook != nil {
		h.storageSnapshotHook(p, index)
	}
	if err := h.interrupt("storage-snapshot-before"); err != nil {
		return "", err
	}
	if h.storageSnapshots == nil {
		h.storageSnapshots = map[string]string{}
	}
	id := p.Snapshots[index].ID
	if h.storageSnapshots[id] == "" {
		h.storageSnapshots[id] = fmt.Sprint(8000 + len(h.storageSnapshots))
		h.storageSnapshotCreates++
	}
	return h.storageSnapshots[id], h.interrupt("storage-snapshot")
}
func (h *diskHostDouble) InspectStorageSnapshot(_ context.Context, _ StoragePool, p DiskGeneration, index int) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	guid := h.storageSnapshots[p.Snapshots[index].ID]
	if guid == "" || p.Snapshots[index].GUID != "" && p.Snapshots[index].GUID != guid {
		return "", ErrDiskGeneration
	}
	return guid, nil
}

func (h *diskHostDouble) StorageGUIDs(context.Context, StoragePool) (map[string]bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	present := map[string]bool{}
	for _, volumes := range []map[string]diskVolume{h.templates, h.roots, h.data} {
		for _, v := range volumes {
			present[v.GUID] = true
		}
	}
	for _, snapshots := range []map[string]string{h.checkpoints, h.storageSnapshots, h.restoreSources} {
		for _, guid := range snapshots {
			present[guid] = true
		}
	}
	return present, nil
}

func diskGenerationFixture(t *testing.T) (*Registry, Machine, *diskHostDouble, string, DiskGenerationRequest) {
	t.Helper()
	r, machine, disks, directory, volumes := storageLayoutFixture(t)
	p, err := r.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("3", 32), DataVolumeIDs: []string{volumes[1].ID, volumes[0].ID}}, 123)
	if err != nil {
		_ = r.Close()
		t.Fatal(err)
	}
	return r, machine, disks, directory, DiskGenerationRequest{RequestID: strings.Repeat("4", 32), LayoutID: p.ID}
}
func TestDiskGenerationUnixRecoversPartialEffectsAcknowledgementsAndPublication(t *testing.T) {
	t.Parallel()
	r, machine, disks, directory, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_generation_intent BEFORE INSERT ON disk_generations BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 0 {
		t.Fatal("native snapshot preceded durable intent", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_generation_intent"); err != nil {
		t.Fatal(err)
	}
	disks.storageSnapshotHook = func(p DiskGeneration, index int) {
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM disk_generation_members WHERE generation_id=?", p.ID).Scan(&count); err != nil || count != 3 {
			t.Error("native effect preceded the complete member intent", count, err)
		}
	}
	disks.fail = "storage-snapshot"
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 1 {
		t.Fatal("lost native acknowledgement did not leave one snapshot", err)
	}
	items, err := client.DiskGenerations(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].Snapshots[0].GUID != "" || len(items[0].Snapshots) != 3 {
		t.Fatal("partial generation became published or lost its intent", items, err)
	}
	partial := items[0]
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat("5", 32), Key: "later", CapacityBytes: 32 << 20}); err == nil {
		t.Fatal("a pending generation allowed allocation changes")
	}
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("6", 32), ExpectedLayoutID: q.LayoutID, DataVolumeIDs: []string{partial.Layout.Storage.Volumes[1].ID, partial.Layout.Storage.Volumes[2].ID}}); err == nil {
		t.Fatal("a pending generation allowed head changes")
	}
	changed := q
	changed.LayoutID = strings.Repeat("f", 32)
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, changed); err == nil {
		t.Fatal("a changed request reused snapshot authority")
	}
	if _, err := client.CheckpointRoot(t.Context(), machine.ID, strings.Repeat("7", 32)); err == nil {
		t.Fatal("a pending complete generation allowed an unrelated root checkpoint")
	}
	physical, network, dns, firewall := r.launcher, r.network, r.networkServices, r.firewall
	identities, storage, resolver := r.identities, r.storage, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.resolver, r.diskHost = physical, network, dns, firewall, identities, storage, resolver, disks
	client = registryTestClient(t, r)
	defer client.Close()
	disks.fail = ""
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_member_ack BEFORE UPDATE ON disk_generation_members WHEN NEW.snapshot_guid IS NOT NULL BEGIN SELECT RAISE(ABORT,'member acknowledgement lost'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 1 {
		t.Fatal("unacknowledged member progress allowed later snapshot effects", err)
	}
	items, err = client.DiskGenerations(t.Context())
	if err != nil || items[0].Snapshots[0].GUID != "" {
		t.Fatal("failed member acknowledgement leaked committed progress", items, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_member_ack; CREATE TRIGGER deny_generation_publish BEFORE UPDATE ON disk_generations WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'publication unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 3 {
		t.Fatal("publication failure did not retain the complete native set", err)
	}
	items, err = client.DiskGenerations(t.Context())
	if err != nil || items[0].Stage != "planned" {
		t.Fatal("failed publication released the operation", items, err)
	}
	for _, s := range items[0].Snapshots {
		if s.GUID == "" {
			t.Fatal("publication failure lost an acknowledged member", items)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_generation_publish"); err != nil {
		t.Fatal(err)
	}
	transport := client.http.Transport
	client.http.Transport = runtimeResponseTransport{base: transport, change: func(request *http.Request, response *http.Response) error {
		if request.Method == http.MethodPost && strings.HasSuffix(request.URL.Path, "/disk-generations") && response.StatusCode == http.StatusOK {
			return io.ErrUnexpectedEOF
		}
		return nil
	}}
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("successful publication reply was not lost", err)
	}
	client.http.Transport = transport
	items, err = client.DiskGenerations(t.Context())
	if err != nil || items[0].Stage != "ready" || disks.storageSnapshotCreates != 3 {
		t.Fatal("lost HTTP reply lost the published set", items, err)
	}
	ready := items[0]
	if ready.ID != partial.ID || ready.Snapshots[0].ID != partial.Snapshots[0].ID || ready.Layout.Storage.Volumes[1].Key != "containers" {
		t.Fatal("recovery changed operation identity or attachment order", ready)
	}
	replay, err := client.CheckpointStorage(t.Context(), machine.ID, q)
	if err != nil || !reflect.DeepEqual(replay, ready) || disks.storageSnapshotCreates != 3 {
		t.Fatal("completed retry changed the receipt or repeated creation", replay, err)
	}
	if _, err := client.PublishStorageLayout(t.Context(), machine.ID, StorageLayoutRequest{RequestID: strings.Repeat("8", 32), ExpectedLayoutID: q.LayoutID, DataVolumeIDs: []string{ready.Layout.Storage.Volumes[2].ID, ready.Layout.Storage.Volumes[1].ID}}); err != nil {
		t.Fatal(err)
	}
	replay, err = client.CheckpointStorage(t.Context(), machine.ID, q)
	if err != nil || !reflect.DeepEqual(replay, ready) {
		t.Fatal("later head selection reinterpreted the original generation", replay, err)
	}
	delete(disks.storageSnapshots, ready.Snapshots[1].ID)
	if _, err := client.CheckpointStorage(t.Context(), machine.ID, q); err == nil || disks.storageSnapshotCreates != 3 {
		t.Fatal("ready generation accepted or recreated a missing snapshot", err)
	}
	items, err = client.DiskGenerations(t.Context())
	if err != nil || !reflect.DeepEqual(items[0], ready) {
		t.Fatal("failed ready inspection changed retained recovery evidence", items, err)
	}
}
func TestDiskGenerationDestructionAccountsForPlannedUnacknowledgedAndCompleteSets(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"before-native", "native-unacknowledged", "partial-acknowledged", "ready"} {
		t.Run(phase, func(t *testing.T) {
			t.Parallel()
			r, machine, disks, _, q := diskGenerationFixture(t)
			defer func() { _ = r.Close() }()
			switch phase {
			case "before-native":
				disks.fail = "storage-snapshot-before"
			case "native-unacknowledged":
				disks.fail = "storage-snapshot"
			case "partial-acknowledged":
				disks.storageSnapshotHook = func(_ DiskGeneration, index int) {
					if index == 1 {
						disks.fail = "storage-snapshot-before"
					}
				}
			}
			p, err := r.CheckpointStorage(t.Context(), machine.ID, q, 123)
			if (phase == "ready") != (err == nil) {
				t.Fatal("fixture did not reach the requested boundary", phase, p, err)
			}
			var before string
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM disk_generations WHERE id=?", p.ID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			disks.fail = ""
			disks.storageSnapshotHook = nil
			if phase == "ready" {
				// A complete generation can still be cloned, so its source
				// machine is protected until the generation is retired.
				_, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
				var backing *baseBacking
				if !errors.Is(err, ErrBaseBacking) || !errors.As(err, &backing) || backing.GenerationID != p.ID || backing.MachineID != machine.ID {
					t.Fatal("destruction would orphan a live generation", err)
				}
				review, err := r.ReviewGenerationRetirement(t.Context(), p.ID)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := r.RetireDiskGeneration(t.Context(), p.ID, GenerationRetirementRequest{RequestID: strings.Repeat("c", 32), ReviewSHA256: review.SHA256}, 123); err != nil {
					t.Fatal(err)
				}
			}
			snapshots := len(disks.storageSnapshots)
			frozen, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("b", 32), 123)
			if err != nil || len(frozen.DiskGenerations) != 1 || !reflect.DeepEqual(frozen.DiskGenerations[0], p) {
				t.Fatal("destruction reservation omitted or changed its disk-generation set", frozen, err)
			}
			parent := readyNetworkCleanup(t, r, machine)
			disks.fail = "remove-storage"
			if _, err := r.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("f", 32), 123); err == nil {
				t.Fatal("native removal acknowledgement was not lost")
			}
			pending, err := r.StorageCleanups(t.Context())
			if err != nil || len(pending) != 1 || len(pending[0].Objects) != 3+snapshots || len(pending[0].Plan.DiskGenerations) != 1 {
				t.Fatal("retirement omitted committed or unacknowledged members", pending, err)
			}
			disks.fail = ""
			result, err := r.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("f", 32), 123)
			if err != nil || result.Stage != "ready" || len(disks.storageSnapshots) != 0 || len(disks.roots) != 0 || len(disks.data) != 0 {
				t.Fatal("complete storage retirement left owned resources", result, err)
			}
			var after string
			if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM disk_generations WHERE id=?", p.ID).Scan(&after); err != nil || before != after {
				t.Fatal("retirement rewrote generation history", err)
			}
			items, err := r.DiskGenerations(t.Context())
			if err != nil || len(items) != 1 {
				t.Fatal("historical generation became unreadable", items, err)
			}
		})
	}
}

func TestDiskGenerationReleasesLaunchAdmissionDuringNativeCheckpoint(t *testing.T) {
	t.Parallel()
	r, machine, disks, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	spec := machine.Spec
	spec.Name = "other-generation-stop"
	other, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("8", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), other.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), other.Machine.ID, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartBootstrapCanary(t.Context(), other.Machine.ID, strings.Repeat("9", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	disks.storageSnapshotHook = func(_ DiskGeneration, index int) {
		if index == 0 {
			close(entered)
			<-release
		}
	}
	done := make(chan error, 1)
	go func() { _, err := r.CheckpointStorage(t.Context(), machine.ID, q, 123); done <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("native snapshot boundary was not reached")
	}
	stopped := make(chan error, 1)
	go func() { _, err := r.StopBootstrapCanary(t.Context(), other.Machine.ID, true, 123); stopped <- err }()
	select {
	case err := <-stopped:
		if err != nil {
			unblock()
			_ = <-done
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		unblock()
		_ = <-done
		t.Fatal("native checkpoint held unrelated stop admission")
	}
	unblock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestDiskGenerationRechecksWholeSourceAfterNativeSnapshotsBeforePublication(t *testing.T) {
	t.Parallel()
	r, machine, disks, _, q := diskGenerationFixture(t)
	defer func() { _ = r.Close() }()
	head, err := r.StorageHead(t.Context(), machine.ID)
	if err != nil {
		t.Fatal(err)
	}
	target := head.Layout.Storage.Volumes[1].ID
	disks.storageSnapshotHook = func(p DiskGeneration, index int) {
		if index == len(p.Snapshots)-1 {
			v := disks.data[target]
			v.GUID = "998877"
			disks.data[target] = v
		}
	}
	if _, err := r.CheckpointStorage(t.Context(), machine.ID, q, 123); err == nil {
		t.Fatal("generation published after the source identity changed during native work")
	}
	items, err := r.DiskGenerations(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "planned" || disks.storageSnapshotCreates != 3 {
		t.Fatal("source conflict discarded partial recovery evidence", items, err)
	}
}
