package machined

import (
	"errors"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The owner, Unix transport, SQLite, definition and cleanup graph are real.
// Native allocation, VM processes and guest execution are doubled. The shipped
// formatter has separate filesystem/tool evidence, not supplied by this host.
func TestBuilderStorageUnixOwnsFreshDisksAndMountVerificationAcrossRestart(t *testing.T) {
	t.Parallel()
	r, original, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	identities, storage, resolver := r.identities, r.storage, r.resolver
	failedMount, contacts := true, 0
	bind := func() {
		r.diskHost, r.identities, r.storage, r.resolver = disks, identities, storage, resolver
		r.network, r.networkServices, r.firewall = network, dns, firewall
		r.launcher = completeRestoreGuestHost(t, completeRestoreLaunch{physical}, directory, &failedMount, &contacts)
	}
	bind()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	q := BuilderStorageRequest{RequestID: strings.Repeat("a", 32), Spec: original.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
	q.Spec.Name, q.Spec.CPUs, q.Spec.MemoryMiB = "complete-builder", 3, 768
	actor := uint32(os.Geteuid())
	effects := 0
	disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
		if phase != "clone" && phase != "prepare-data-volume" {
			return
		}
		effects++
		var members int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_storage_members m JOIN builder_storage b ON b.id=m.builder_id WHERE b.machine_id=?", root.MachineID).Scan(&members); err != nil || members != 3 {
			t.Error("allocation preceded the complete immutable disk plan", members, err)
		}
	}
	transport := client.http.Transport
	for _, capability := range []string{builderStorageCapability, storageDeviceIdentityCapability} {
		client.http.Transport = withoutRuntimeCapability(transport, capability)
		if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
			t.Fatal("older service accepted builder formatting", capability)
		}
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_storage").Scan(&count); err != nil || count != 0 || effects != 0 {
			t.Fatal("missing capability crossed the builder intent boundary", count, effects, err)
		}
	}
	client.http.Transport = transport
	if err := client.request(t.Context(), http.MethodPost, "/v1/builder-storage", map[string]any{"request_id": q.RequestID, "spec": q.Spec, "data": q.Data, "machine_id": original.ID}, nil); err == nil || effects != 0 {
		t.Fatal("caller selected an existing machine for formatting")
	}
	legacySpec := q.Spec
	legacySpec.Name = "protected-legacy-builder"
	legacy, err := r.DefineBaseBuilder(t.Context(), DefineMachineRequest{RequestID: strings.Repeat("9", 32), Spec: legacySpec}, actor)
	if err != nil {
		t.Fatal(err)
	}
	adopt := q
	adopt.Spec = legacySpec
	if _, err := client.CreateBuilderStorage(t.Context(), adopt); err == nil || effects != 0 {
		t.Fatal("fresh preparation adopted an existing protected builder", err, effects)
	}
	var adopted int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_storage WHERE machine_id=?", legacy.Machine.ID).Scan(&adopted); err != nil || adopted != 0 {
		t.Fatal("existing builder acquired a formatting owner", adopted, err)
	}
	physical.denyAdmission = true
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("RAM pressure admitted a new builder")
	}
	physical.denyAdmission = false
	var memoryDenied int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_storage").Scan(&memoryDenied); err != nil || memoryDenied != 0 || effects != 0 {
		t.Fatal("RAM refusal reached builder allocation", memoryDenied, effects, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_builder_plan BEFORE INSERT ON builder_storage_members WHEN NEW.position=2 BEGIN SELECT RAISE(ABORT,'map unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil || effects != 0 {
		t.Fatal("incomplete member reservation reached allocation", err, effects)
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_names WHERE name=?", q.Spec.Name).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed member plan retained a machine name", count, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_builder_plan"); err != nil {
		t.Fatal(err)
	}
	disks.fail = "prepare-data-volume"
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("lost native allocation acknowledgement reported readiness")
	}
	items, err := client.BuilderStorages(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "preparing" || contacts != 0 {
		t.Fatal("uncertain native allocation escaped its owner", items, err, contacts)
	}
	planned := items[0]
	if planned.Machine.ID == original.ID || planned.Machine.Spec.Purpose != BaseBuilderPurpose || planned.Machine.Spec.CPUs != 3 || planned.Machine.Spec.MemoryMiB != 768 || len(planned.VolumeIDs) != 3 || len(planned.Filesystems) != 2 {
		t.Fatal("builder adopted another machine or lost its resource/filesystem plan", planned)
	}
	if _, err := client.PrepareRootDisk(t.Context(), planned.Machine.ID); err == nil {
		t.Fatal("public preparation bypassed the incomplete builder")
	}
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("failed cold mount verification reported ready")
	}
	b, err := r.builderStorage(t.Context(), planned.ID)
	if err != nil || b.Stage != "verifying" || len(b.Boots) != 2 || b.Boots[0].Receipt == nil || b.Boots[1].Receipt != nil || !reflect.DeepEqual(b.VolumeIDs, planned.VolumeIDs) || !reflect.DeepEqual(b.Filesystems, planned.Filesystems) {
		t.Fatal("verification failure lost allocation or first-boot acknowledgement", b.Stage, err)
	}
	before := contacts
	if connection, err := client.OpenGuestControl(t.Context(), b.Machine.ID); err == nil {
		_ = connection.Close()
		t.Fatal("ordinary guest command bypassed exclusive builder boot")
	}
	if _, err := client.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("b", 32)); err == nil || contacts != before {
		t.Fatal("ordinary boot bypassed verification or contacted the guest", err, contacts)
	}
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	bind()
	client = registryTestClient(t, r)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_builder_ready BEFORE UPDATE ON builder_storage WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready acknowledgement lost');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateBuilderStorage(t.Context(), q); err == nil {
		t.Fatal("lost readiness acknowledgement reported success")
	}
	b, err = r.builderStorage(t.Context(), planned.ID)
	if err != nil || b.Stage != "stopping" || b.Boots[1].Receipt == nil || b.Boots[1].Receipt.Action != "verify" || b.Boots[0].Receipt.Binding.GuestBootID == b.Boots[1].Receipt.Binding.GuestBootID {
		t.Fatal("lost ready acknowledgement lost distinct cold mount proof", b.Stage, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_builder_ready"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.CreateBuilderStorage(t.Context(), q)
	if err != nil || ready.Stage != "ready" || physical.activations != 2 {
		t.Fatal("builder recovery failed or repeated a boot", ready.Stage, err, physical.activations)
	}
	before, reads := contacts, physical.storageSerialReads
	again, err := client.CreateBuilderStorage(t.Context(), q)
	if err != nil || !reflect.DeepEqual(again, ready) || contacts != before || physical.storageSerialReads != reads {
		t.Fatal("completed retry performed guest or native work", err)
	}
	changed := q
	changed.Spec.MemoryMiB++
	if _, err := client.CreateBuilderStorage(t.Context(), changed); err == nil || contacts != before {
		t.Fatal("changed request adopted prepared builder", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_storage_members SET filesystem_uuid=? WHERE builder_id=? AND position=1", strings.Repeat("f", 32), ready.ID); err == nil {
		t.Fatal("filesystem identity intent was mutable")
	}
	var validRecord []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_storage WHERE id=?", ready.ID).Scan(&validRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_storage SET record=json_remove(record,'$.boots[1].receipt') WHERE id=?", ready.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := client.BuilderStorages(t.Context()); err == nil {
		t.Fatal("ready builder without cold mount proof was accepted")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_storage SET record=? WHERE id=?", validRecord, ready.ID); err != nil {
		t.Fatal(err)
	}
	started, err := client.StartMachine(t.Context(), ready.Machine.ID, strings.Repeat("c", 32))
	if err != nil || started.Stage != "running" || started.Plan.Network == nil || strings.Contains(strings.Join(builderBootArguments(started.Plan), " "), "sw.builder_storage=") || strings.Contains(strings.Join(builderBootArguments(started.Plan), " "), "systemd.mask=") {
		t.Fatal("normal application boot failed or retained preparation masks", started.Stage, err)
	}
	if _, err := r.ReserveBuilderSeal(t.Context(), ready.Machine.ID, strings.Repeat("d", 32), actor); !errors.Is(err, ErrBuilderSeal) {
		t.Fatal("root-only sealing admitted a complete data builder", err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_seal_reservations WHERE machine_id=?", ready.Machine.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("legacy sealing reserved an incomplete capture", count, err)
	}
	if _, err := client.StopMachine(t.Context(), ready.Machine.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := client.DestroyMachine(t.Context(), ready.Machine.ID, strings.Repeat("e", 32), false); err != nil {
		t.Fatal("prepared builder could not retire all allocations", err)
	}
	before = effects
	_, _ = client.CreateBuilderStorage(t.Context(), q)
	if effects != before {
		t.Fatal("retired builder request recreated native resources")
	}
}
