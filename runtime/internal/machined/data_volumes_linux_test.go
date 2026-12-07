package machined

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

func (h *diskHostDouble) PrepareDataVolume(_ context.Context, _ StoragePool, v DataVolume) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.enter("prepare-data-volume", ImageTemplate{}, RootDisk{ID: v.ID, MachineID: v.MachineID})
	if err := h.interrupt("data-before-create"); err != nil {
		return diskVolume{}, err
	}
	if h.data == nil {
		h.data = make(map[string]diskVolume)
	}
	if _, ok := h.data[v.ID]; !ok {
		h.data[v.ID] = diskVolume{GUID: fmt.Sprint(5000 + len(h.data)), Bytes: v.CapacityBytes, OriginGUID: v.CloneSource.originGUID()}
	}
	return h.data[v.ID], h.interrupt("prepare-data-volume")
}

func (h *diskHostDouble) InspectDataVolume(_ context.Context, _ StoragePool, v DataVolume) (diskVolume, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	actual, ok := h.data[v.ID]
	if !ok || actual.GUID != v.GUID || actual.Bytes != v.CapacityBytes {
		return diskVolume{}, ErrDataVolume
	}
	return actual, nil
}

func TestDataVolumeUnixRecoversIntentAndNativeAcknowledgementsBeforeDestruction(t *testing.T) {
	t.Parallel()
	r, machine, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	request := DataVolumeRequest{RequestID: strings.Repeat("1", 32), Key: "database", CapacityBytes: 32 << 20}
	effects := 0
	disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
		if phase != "prepare-data-volume" {
			return
		}
		effects++
		var id, stage string
		if err := r.db.QueryRowContext(t.Context(), "SELECT id,stage FROM data_volumes WHERE machine_id=? AND volume_key=?", machine.ID, request.Key).Scan(&id, &stage); err != nil || id != root.ID || stage != "planned" {
			t.Error("native allocation preceded durable intent", id, stage, err)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_data_intent BEFORE INSERT ON data_volumes BEGIN SELECT RAISE(ABORT,'intent unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, request); err == nil || effects != 0 {
		t.Fatal("allocation preceded intent acknowledgement", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_data_intent"); err != nil {
		t.Fatal(err)
	}
	disks.fail = "prepare-data-volume"
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, request); err == nil || effects != 1 || len(disks.data) != 1 {
		t.Fatal("lost creation reply was not exercised", err)
	}
	retained, err := client.DataVolumes(t.Context())
	if err != nil || len(retained) != 1 || retained[0].Stage != "planned" || retained[0].GUID != "" {
		t.Fatal("uncertain allocation invented a GUID", retained, err)
	}
	firstID := retained[0].ID
	nativeGUID := disks.data[firstID].GUID
	identities, storage, resolver := r.identities, r.storage, r.resolver
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	r.launcher, r.diskHost, r.network, r.networkServices, r.firewall, r.identities, r.storage, r.resolver = physical, disks, network, dns, firewall, identities, storage, resolver
	client = registryTestClient(t, r)
	disks.fail = ""
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_data_ack BEFORE UPDATE ON data_volumes WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, request); err == nil || len(disks.data) != 1 || disks.data[firstID].GUID != nativeGUID {
		t.Fatal("lost publication repeated allocation", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_data_ack"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.PrepareDataVolume(t.Context(), machine.ID, request)
	if err != nil || ready.ID != firstID || ready.GUID != nativeGUID || ready.Stage != "ready" {
		t.Fatal(ready, err)
	}
	effectsBefore := effects
	replay, err := client.PrepareDataVolume(t.Context(), machine.ID, request)
	if err != nil || !reflect.DeepEqual(replay, ready) || effects != effectsBefore {
		t.Fatal("ready replay changed allocation", replay, err)
	}
	original := disks.data[firstID]
	disks.data[firstID] = diskVolume{GUID: "999999", Bytes: original.Bytes, OriginGUID: "-"}
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, request); err == nil || effects != effectsBefore {
		t.Fatal("ready preparation adopted replacement data", err)
	}
	unchanged, err := client.DataVolumes(t.Context())
	if err != nil || len(unchanged) != 1 || unchanged[0] != ready {
		t.Fatal("failed inspection rewrote a completed receipt", unchanged, err)
	}
	disks.data[firstID] = original
	changed := request
	changed.CapacityBytes *= 2
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, changed); err == nil || effects != effectsBefore {
		t.Fatal("changed intent allocated or resized a volume", err)
	}
	changed = request
	changed.RequestID = strings.Repeat("2", 32)
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, changed); err == nil || effects != effectsBefore {
		t.Fatal("another request took the volume key", err)
	}
	if _, err := client.StartMachine(t.Context(), machine.ID, strings.Repeat("3", 32)); err == nil || physical.activations != 0 {
		t.Fatal("staged data disappeared behind a root-only boot", err)
	}
	if attempts, err := r.Launches(t.Context()); err != nil || len(attempts) != 0 {
		t.Fatal("staged data reached cold preparation intent", attempts, err)
	}
	if _, err := r.PersistentStorage(t.Context(), machine.ID); !errors.Is(err, ErrPersistentStorage) {
		t.Fatal("staged data disappeared behind root-only export accounting", err)
	}
	parent := readyNetworkCleanup(t, r, machine)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_data_cleanup_ack BEFORE UPDATE ON machine_storage_cleanups WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'removal acknowledgement unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("4", 32)); err == nil || len(disks.data) != 0 || len(disks.roots) != 0 {
		t.Fatal("lost destruction acknowledgement was not exercised", err)
	}
	pendingCleanup, err := client.StorageCleanups(t.Context())
	if err != nil || len(pendingCleanup) != 1 || pendingCleanup[0].Stage != "removing" || len(pendingCleanup[0].Plan.DataVolumes) != 1 {
		t.Fatal("lost removal reply dropped the staged volume set", pendingCleanup, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_data_cleanup_ack"); err != nil {
		t.Fatal(err)
	}
	cleaned, err := client.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("4", 32))
	if err != nil || cleaned.Stage != "ready" || len(cleaned.Plan.DataVolumes) != 1 || cleaned.Plan.DataVolumes[0] != ready || len(disks.data) != 0 || len(disks.roots) != 0 {
		t.Fatal("destruction omitted a staged volume", cleaned, err)
	}
	after, err := client.DataVolumes(t.Context())
	if err != nil || len(after) != 1 || !reflect.DeepEqual(after[0], ready) {
		t.Fatal("destruction changed historical allocation receipt", after, err)
	}
	if _, err := client.PrepareDataVolume(t.Context(), machine.ID, request); err == nil || effects != effectsBefore {
		t.Fatal("historical preparation recreated retired data", err)
	}
	disks.data[firstID] = diskVolume{GUID: "999999", Bytes: ready.CapacityBytes, OriginGUID: "-"}
	if _, err := client.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("4", 32)); err == nil || disks.data[firstID].GUID != "999999" {
		t.Fatal("completed cleanup deleted replacement data", err)
	}
}

func TestDataVolumeDestructionIncludesUnpublishedAllocations(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"before-native", "native-reply-lost"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, _, _, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			disks := r.diskHost.(*diskHostDouble)
			q := DataVolumeRequest{RequestID: strings.Repeat("1", 32), Key: "pending", CapacityBytes: 1 << 20}
			if kind == "before-native" {
				disks.fail = "data-before-create"
			} else {
				disks.fail = "prepare-data-volume"
			}
			if _, err := r.PrepareDataVolume(t.Context(), machine.ID, q, 123); err == nil {
				t.Fatal("preparation fault did not retain intent")
			}
			items, err := r.DataVolumes(t.Context())
			if err != nil || len(items) != 1 || items[0].Stage != "planned" || items[0].GUID != "" {
				t.Fatal(items, err)
			}
			if kind == "before-native" && len(disks.data) != 0 || kind == "native-reply-lost" && len(disks.data) != 1 {
				t.Fatal("native fault did not exercise the expected allocation boundary")
			}
			parent := readyNetworkCleanup(t, r, machine)
			cleaned, err := r.CleanupMachineStorage(t.Context(), parent.ID, strings.Repeat("2", 32), 123)
			if err != nil || cleaned.Stage != "ready" || len(cleaned.Plan.DataVolumes) != 1 || cleaned.Plan.DataVolumes[0] != items[0] || len(disks.data) != 0 {
				t.Fatal("unpublished allocation escaped destruction", cleaned, err)
			}
			after, err := r.DataVolumes(t.Context())
			if err != nil || !reflect.DeepEqual(after, items) {
				t.Fatal("destruction invented a creation acknowledgement", after, err)
			}
		})
	}
}

func TestDataVolumePreparationExcludesOwnBootAndPermitsOtherStop(t *testing.T) {
	t.Parallel()
	r, machine, _, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	spec := machine.Spec
	spec.Name = "independent-stop"
	defined, err := r.DefineMachine(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("8", 32), Spec: spec}, 123)
	if err != nil {
		t.Fatal(err)
	}
	other := defined.Machine.ID
	if _, err := r.PrepareRootDisk(t.Context(), other, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareHostIdentity(t.Context(), other, 123); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartBootstrapCanary(t.Context(), other, strings.Repeat("9", 32), 123, false); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var finish sync.Once
	unblock := func() { finish.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	defer unblock()
	disks.hook = func(phase string, _ ImageTemplate, _ RootDisk) {
		if phase == "prepare-data-volume" {
			close(entered)
			<-release
		}
	}
	prepared := make(chan error, 1)
	go func() {
		_, err := r.PrepareDataVolume(t.Context(), machine.ID, DataVolumeRequest{RequestID: strings.Repeat("1", 32), Key: "independent", CapacityBytes: 1 << 20}, 123)
		prepared <- err
	}()
	select {
	case <-entered:
	case err := <-prepared:
		t.Fatal("preparation did not reach native work", err)
	case <-time.After(5 * time.Second):
		t.Fatal("preparation did not reach native work")
	}
	stopped := make(chan error, 1)
	go func() {
		_, err := r.StopBootstrapCanary(t.Context(), other, true, 123)
		stopped <- err
	}()
	booted := make(chan error, 1)
	go func() {
		_, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("2", 32), 123)
		booted <- err
	}()
	bootRefusedBeforeRelease := false
	select {
	case err := <-booted:
		bootRefusedBeforeRelease = true
		if !errors.Is(err, ErrDataVolume) {
			t.Error("own cold boot did not refuse staged storage", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("own cold boot entered preparation during data allocation")
	}
	stoppedBeforeRelease := false
	select {
	case err := <-stopped:
		stoppedBeforeRelease = true
		if err != nil {
			t.Error("unrelated forced stop failed", err)
		}
	case <-time.After(3 * time.Second):
		t.Error("native data preparation held the shared launch owner")
	}
	unblock()
	if !bootRefusedBeforeRelease {
		select {
		case _ = <-booted:
		case <-time.After(5 * time.Second):
			t.Fatal("cold boot did not return after preparation release")
		}
	}
	if !stoppedBeforeRelease {
		select {
		case _ = <-stopped:
		case <-time.After(5 * time.Second):
			t.Fatal("forced stop did not finish after preparation release")
		}
	}
	select {
	case err := <-prepared:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("preparation did not finish after release")
	}
	attempts, err := r.Launches(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, attempt := range attempts {
		if attempt.MachineID == machine.ID {
			t.Fatal("data allocation admitted an overlapping cold writer")
		}
	}
}

func TestDataVolumeUnixRejectsCallerSuppliedHostPaths(t *testing.T) {
	t.Parallel()
	r, machine, _, disks, _ := canaryRegistry(t)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	var receipt DataVolume
	request := map[string]any{"request_id": strings.Repeat("1", 32), "key": "external", "capacity_bytes": 1 << 20, "path": "/dev/zvol/foreign/root"}
	if err := client.request(t.Context(), http.MethodPost, "/v1/machines/"+machine.ID+"/data-volumes", request, &receipt); err == nil {
		t.Fatal("the runtime accepted a caller-selected host path")
	}
	items, err := r.DataVolumes(t.Context())
	if err != nil || len(items) != 0 || len(disks.data) != 0 {
		t.Fatal("invalid input reached allocation intent or native work", items, err)
	}
}

func TestDataVolumeAdmissionRefusesActiveOrUncertainWritersAndForeignRecords(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"running", "terminal-but-active", "unknown-inactivity", "open-stream", "retiring", "foreign-record"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
			defer func() { _ = r.Close() }()
			disks := r.diskHost.(*diskHostDouble)
			q := DataVolumeRequest{RequestID: strings.Repeat("1", 32), Key: "guarded", CapacityBytes: 1 << 20}
			switch kind {
			case "running", "terminal-but-active", "unknown-inactivity", "open-stream":
				if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("3", 32), 123); err != nil {
					t.Fatal(err)
				}
				if kind == "open-stream" {
					if _, _, err := r.reserveGuestControl(t.Context(), machine.ID, false); err != nil {
						t.Fatal(err)
					}
					defer r.releaseGuestControl(machine.ID)
				}
				if kind != "running" {
					stopped, err := r.StopMachine(t.Context(), machine.ID, true, 123)
					if err != nil || stopped.Launch == nil {
						t.Fatal(err)
					}
					if kind == "terminal-but-active" {
						if err := physical.Start(t.Context(), *stopped.Launch); err != nil {
							t.Fatal(err)
						}
					}
					physical.failObservation = kind == "unknown-inactivity"
				}
			case "retiring":
				if _, err := r.ReserveMachineDestruction(t.Context(), machine.ID, strings.Repeat("3", 32), 123); err != nil {
					t.Fatal(err)
				}
			case "foreign-record":
				if _, err := r.PrepareDataVolume(t.Context(), machine.ID, q, 123); err != nil {
					t.Fatal(err)
				}
				if _, err := r.db.ExecContext(t.Context(), "UPDATE data_volumes SET record=json_set(record,'$.machine_id',?)", strings.Repeat("f", 32)); err != nil {
					t.Fatal(err)
				}
			}
			effects := 0
			disks.hook = func(phase string, _ ImageTemplate, _ RootDisk) {
				if phase == "prepare-data-volume" {
					effects++
				}
			}
			before := len(disks.data)
			if _, err := r.PrepareDataVolume(t.Context(), machine.ID, q, 123); err == nil || effects != 0 || len(disks.data) != before {
				t.Fatal("admission widened the machine writer set", err)
			}
		})
	}
}
