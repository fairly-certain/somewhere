package machined

import (
	"context"
	"errors"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestGenerationCloneUnixRecoversCompleteAllocationAndIdentityBeforeNormalUse(t *testing.T) {
	t.Parallel()
	r, m, physical, network, dns, firewall, directory := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	disks := r.diskHost.(*diskHostDouble)
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("7", 32), Bytes: int64(m.Spec.DiskGiB) << 30, BlockSize: 4096, SuperblockSHA256: strings.Repeat("a", 64)}
	actor := uint32(os.Geteuid())
	var data []DataVolume
	for i, key := range []string{"database", "containers"} {
		v, err := r.PrepareDataVolume(t.Context(), m.ID, DataVolumeRequest{RequestID: strings.Repeat(string(rune('a'+i)), 32), Key: key, CapacityBytes: 32 << 20}, actor)
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, v)
	}
	layout, err := r.PublishStorageLayout(t.Context(), m.ID, StorageLayoutRequest{RequestID: strings.Repeat("c", 32), DataVolumeIDs: []string{data[1].ID, data[0].ID}}, actor)
	if err != nil {
		t.Fatal(err)
	}
	source, err := r.CheckpointStorage(t.Context(), m.ID, DiskGenerationRequest{RequestID: strings.Repeat("d", 32), LayoutID: layout.ID}, actor)
	if err != nil {
		t.Fatal(err)
	}
	originalRoot, err := r.rootDisk(t.Context(), m.ID)
	if err != nil {
		t.Fatal(err)
	}
	identities, storage, resolver := r.identities, r.storage, r.resolver
	failedMount := true
	contacts := 0
	bind := func() {
		r.diskHost, r.identities, r.storage, r.resolver = disks, identities, storage, resolver
		r.network, r.networkServices, r.firewall = network, dns, firewall
		r.launcher = completeRestoreGuestHost(t, completeRestoreLaunch{physical}, directory, &failedMount, &contacts)
	}
	bind()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	q := GenerationCloneRequest{RequestID: strings.Repeat("e", 32), GenerationID: source.ID, Name: "complete-clone", CPUs: 3, MemoryMiB: 768}
	effects := 0
	disks.hook = func(phase string, _ ImageTemplate, root RootDisk) {
		if phase != "clone" && phase != "prepare-data-volume" {
			return
		}
		effects++
		var id string
		if err := r.db.QueryRowContext(t.Context(), "SELECT id FROM generation_clones WHERE machine_id=?", root.MachineID).Scan(&id); err != nil {
			t.Error("allocation preceded clone intent", err)
			return
		}
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clone_members WHERE clone_id=?", id).Scan(&count); err != nil || count != 3 {
			t.Error("allocation preceded complete member intent", count, err)
		}
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_clone_map BEFORE INSERT ON generation_clone_members WHEN NEW.position=2 BEGIN SELECT RAISE(ABORT,'map unavailable');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil || effects != 0 {
		t.Fatal("native work escaped atomic member reservation", err, effects)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_clone_map"); err != nil {
		t.Fatal(err)
	}
	var reserved int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM generation_clones").Scan(&reserved); err != nil || reserved != 0 {
		t.Fatal("failed member reservation left a clone claim", reserved, err)
	}
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machine_names WHERE name=?", q.Name).Scan(&reserved); err != nil || reserved != 0 {
		t.Fatal("failed member reservation left a machine claim", reserved, err)
	}

	disks.fail = "prepare-data-volume"
	_, allocationErr := r.CloneDiskGeneration(t.Context(), q, actor)
	if allocationErr == nil {
		t.Fatal("lost allocation reply reported ready")
	}
	t.Log("allocation interruption", allocationErr)
	items, err := client.GenerationClones(t.Context())
	if err != nil || len(items) != 1 || items[0].Stage != "preparing" || contacts != 0 {
		t.Fatal("uncertain allocation advanced to guest", items, err, contacts)
	}
	retained := items[0]
	if retained.Machine.Spec.CPUs != 3 || retained.Machine.Spec.MemoryMiB != 768 {
		t.Fatal("resource limits changed")
	}
	allocated, err := r.dataVolumes(t.Context(), retained.Machine.ID)
	if err != nil || len(allocated) != 1 || allocated[0].GUID != "" || allocated[0].CloneSource != cloneVolumeOrigin(source, 1) {
		t.Fatal("lost creation reply lost origin or invented acknowledgement", allocated, err)
	}
	if _, err := r.PrepareRootDisk(t.Context(), retained.Machine.ID, actor); err == nil {
		t.Fatal("public disk preparation bypassed pending clone")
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
	_, mountErr := r.CloneDiskGeneration(t.Context(), q, actor)
	if mountErr == nil {
		t.Fatal("failed mount check reported ready")
	}
	t.Log("mount refusal", mountErr)
	c, err := r.generationClone(t.Context(), retained.ID)
	if err != nil || c.Stage != "activating" || c.StorageCheck != nil || len(c.Data) != 2 {
		t.Fatal("mount refusal lost ordered disks", c.Stage, err)
	}
	if _, err := r.scheduleMachineStart(t.Context(), c.Machine.ID, strings.Repeat("1", 32), actor, false, machineMode); err == nil {
		t.Fatal("normal execution bypassed mount exclusion")
	}
	contactsBeforeSerialRefusal := contacts
	physical.storageSerials = func(int) []string { return []string{"100200", "100200", "100202"} }
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil {
		t.Fatal("ambiguous native disk identities reached ready")
	}
	c, err = r.generationClone(t.Context(), retained.ID)
	if err != nil || c.Stage != "activating" || c.StorageCheck != nil || contacts != contactsBeforeSerialRefusal {
		t.Fatal("ambiguous native disk set reached guest or lost its retry", c.Stage, err, contacts, contactsBeforeSerialRefusal)
	}
	physical.storageSerials = nil
	readsBeforeChange := physical.storageSerialReads
	physical.storageSerials = func(read int) []string {
		if read == readsBeforeChange+2 {
			return []string{"100200", "100202", "100201"}
		}
		return []string{"100200", "100201", "100202"}
	}
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil {
		t.Fatal("native disk identity changed during guest check but clone reported ready")
	}
	c, err = r.generationClone(t.Context(), retained.ID)
	if err != nil || c.Stage != "activating" || c.StorageCheck != nil || contacts != contactsBeforeSerialRefusal+1 {
		t.Fatal("changed native disk identity lost its retry or did not reach guest check", c.Stage, err, contacts)
	}
	physical.storageSerials = nil
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_clone_ready BEFORE UPDATE ON generation_clones WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'ready acknowledgement lost');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.CloneDiskGeneration(t.Context(), q); err == nil {
		t.Fatal("lost ready acknowledgement reported success")
	}
	c, err = r.generationClone(t.Context(), retained.ID)
	if err != nil || c.Stage != "stopping" {
		t.Fatal("lost ready reply lost stop owner", c.Stage, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_clone_ready"); err != nil {
		t.Fatal(err)
	}
	ready, err := client.CloneDiskGeneration(t.Context(), q)
	if err != nil || ready.Stage != "ready" || physical.activations != 2 {
		t.Fatal("clone retry failed or repeated boot", ready.Stage, err, physical.activations)
	}
	if ready.StorageCheck.Schema != 2 || ready.StorageCheck.Devices[1].Serial != "100201" || ready.StorageCheck.Devices[2].Serial != "100202" {
		t.Fatal("ready clone lost native disk identity evidence", ready.StorageCheck)
	}
	if ready.VolumeIDs[0] != retained.VolumeIDs[0] || ready.Data[0].Key != "containers" || ready.Data[1].Key != "database" || ready.Identity.GuestMachineID == source.Machine.ID {
		t.Fatal("clone identities or device order changed")
	}
	before := contacts
	again, err := client.CloneDiskGeneration(t.Context(), q)
	if err != nil || !reflect.DeepEqual(again, ready) || contacts != before {
		t.Fatal("ready replay repeated guest work", err)
	}
	changed := q
	changed.MemoryMiB++
	if _, err := client.CloneDiskGeneration(t.Context(), changed); err == nil {
		t.Fatal("changed retry adopted a clone")
	}
	if root, err := r.rootDisk(t.Context(), m.ID); err != nil || *root != *originalRoot {
		t.Fatal("source root receipt changed", err)
	}
	var readyRecord []byte
	if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM generation_clones WHERE id=?", ready.ID).Scan(&readyRecord); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []struct {
		path  string
		value any
	}{
		{"$.storage_check.binding.invocation_id", strings.Repeat("f", 32)},
		{"$.storage_check.schema", 3},
		{"$.storage_check.schema", 0},
		{"$.storage_check.devices[1].serial", ""},
		{"$.storage_check.devices[2].serial", "100201"},
	} {
		if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=json_set(record,?,?) WHERE id=?", invalid.path, invalid.value, ready.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := client.GenerationClones(t.Context()); err == nil {
			t.Fatal("clone accepted an invalid storage check", invalid)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE generation_clones SET record=? WHERE id=?", readyRecord, ready.ID); err != nil {
			t.Fatal(err)
		}
	}

	client.Close()
	r = reopenLegacyCloneReceipt(t, r, directory, readyRecord, ready.ID)
	bind()
	client = registryTestClient(t, r)
	contactsBeforeLegacyReplay, readsBeforeLegacyReplay := contacts, physical.storageSerialReads
	legacy, err := client.CloneDiskGeneration(t.Context(), q)
	if err != nil || legacy.StorageCheck.Schema != 0 || legacy.StorageCheck.Devices[1].Serial != "" || contacts != contactsBeforeLegacyReplay || physical.storageSerialReads != readsBeforeLegacyReplay {
		t.Fatal("legacy receipt was relabelled or replay contacted a guest or native storage", err)
	}
	started, err := client.StartMachine(t.Context(), ready.Machine.ID, strings.Repeat("7", 32))
	if err != nil || started.Stage != "running" || started.Plan.StorageLayout == nil || started.Plan.StorageLayout.ID != ready.LayoutID {
		t.Fatal("ready clone could not enter ordinary execution", err)
	}
	capture := &snapshotHostDouble{physical: physical}
	restore := &resumeHostDouble{physical: physical}
	r.snapshots, r.restorer, r.memoryFiles = capture, restore, &memoryCleanupDouble{}
	saved, err := client.SuspendMachine(t.Context(), ready.Machine.ID, strings.Repeat("b", 32))
	if err != nil || saved.Generation == nil || saved.Generation.Disks == nil || len(saved.Generation.Disks.Snapshots) != 3 {
		t.Fatal("ready clone could not capture its complete disk/RAM pair", err)
	}
	resumed, err := client.ResumeMachine(t.Context(), ready.Machine.ID, strings.Repeat("c", 32))
	if err != nil || resumed.Result == nil || resumed.Stage != "ready" || restore.loads != 1 || restore.runs != 1 || !reflect.DeepEqual(resumed.Result.Plan.StorageLayout, ready.Layout) {
		t.Fatal("clone origin did not survive paired RAM restoration", err)
	}

	if _, err := client.StopMachine(t.Context(), ready.Machine.ID, false); err != nil {
		t.Fatal("ordinary clone stop failed", err)
	}
	ownGeneration, err := client.CheckpointStorage(t.Context(), ready.Machine.ID, DiskGenerationRequest{RequestID: strings.Repeat("8", 32), LayoutID: ready.LayoutID})
	if err != nil || len(ownGeneration.Snapshots) != 3 || ownGeneration.Machine.Spec.Purpose != GenerationClonePurpose {
		t.Fatal("ready clone could not create a complete recovery generation", err)
	}
	if _, err := client.PrepareDataVolume(t.Context(), ready.Machine.ID, DataVolumeRequest{RequestID: strings.Repeat("2", 32), Key: "extra", CapacityBytes: 32 << 20}); err != nil {
		t.Fatal("ready clone remained excluded from normal storage", err)
	}
	if _, err := client.GenerationClones(t.Context()); err != nil {
		t.Fatal("ordinary additional storage invalidated clone provenance", err)
	}
	pending := q
	pending.RequestID, pending.Name = strings.Repeat("3", 32), "partial-clone"
	disks.fail = "prepare-data-volume"
	if _, err := client.CloneDiskGeneration(t.Context(), pending); err == nil {
		t.Fatal("second partial clone reported ready")
	}
	clones, err := client.GenerationClones(t.Context())
	if err != nil || len(clones) != 2 {
		t.Fatal(clones, err)
	}
	var partial GenerationClone
	for _, c := range clones {
		if c.Request == pending {
			partial = c
		}
	}
	unactivatedRequest := q
	unactivatedRequest.RequestID, unactivatedRequest.Name = strings.Repeat("9", 32), "unactivated-clone"
	r.launcher = &identityGuestHost{launchHost: completeRestoreLaunch{physical}, open: func(context.Context, LaunchAttempt) (net.Conn, error) { return nil, ErrGuestUnavailable }}
	if _, err := client.CloneDiskGeneration(t.Context(), unactivatedRequest); err == nil {
		t.Fatal("unactivated clone reported ready")
	}
	bind()
	retainedClones, err := client.GenerationClones(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var unactivated GenerationClone
	for _, c := range retainedClones {
		if c.Request == unactivatedRequest {
			unactivated = c
		}
	}
	if unactivated.Stage != "identity-preparing" || unactivated.FirstAttemptID == "" {
		t.Fatal("unactivated boot lost its owner", unactivated.Stage)
	}

	roots, snapshots := len(disks.roots), len(disks.storageSnapshots)
	if _, err := client.ReviewGenerationRetirement(t.Context(), source.ID); err == nil {
		t.Fatal("active complete clones released their source to individual retirement")
	}
	sourceRetirement := strings.Repeat("4", 32)
	if _, err := client.DestroyMachine(t.Context(), m.ID, sourceRetirement, true); err == nil {
		t.Fatal("source retirement ignored dependent complete clones")
	}
	if len(disks.roots) != roots || len(disks.storageSnapshots) != snapshots {
		t.Fatal("source retirement removed referenced storage")
	}
	if _, err := client.DestroyMachine(t.Context(), partial.Machine.ID, strings.Repeat("5", 32), true); err != nil {
		t.Fatal("partial clone cleanup failed", err)
	}
	// The ready clone backs its own complete generation, as a refreshed seed
	// does. Destruction names it and waits for its retirement.
	_, err = client.DestroyMachine(t.Context(), ready.Machine.ID, strings.Repeat("6", 32), true)
	var refusal *RuntimeError
	if !errors.As(err, &refusal) || refusal.Code != "machine-backs-generation" || !strings.Contains(refusal.Detail, ownGeneration.ID) || len(disks.storageSnapshots) != snapshots {
		t.Fatal("clone destruction would orphan its own generation", err)
	}
	retireGeneration(t, client, ownGeneration.ID, strings.Repeat("7", 32))
	if _, err := client.DestroyMachine(t.Context(), ready.Machine.ID, strings.Repeat("6", 32), true); err != nil {
		t.Fatal("complete clone cleanup failed", err)
	}
	if _, err := client.DestroyMachine(t.Context(), unactivated.Machine.ID, strings.Repeat("a", 32), true); err != nil {
		t.Fatal("unactivated clone cleanup failed", err)
	}
	if err := r.generationRetirementReferences(t.Context(), source.ID); err != nil {
		t.Fatal("retired clone audit records retained physical generation authority", err)
	}

	beforeRoots := disks.clones
	if _, err := client.CloneDiskGeneration(t.Context(), pending); err == nil || disks.clones != beforeRoots {
		t.Fatal("retired clone request created resources", err)
	}
	retireGeneration(t, client, source.ID, strings.Repeat("9", 32))
	if _, err := client.DestroyMachine(t.Context(), m.ID, sourceRetirement, true); err != nil {
		t.Fatal("retired destinations retained source dependencies", err)
	}
}

// retireGeneration reviews and retires a generation through the client.
func retireGeneration(t *testing.T, client *Client, id, request string) {
	t.Helper()
	review, err := client.ReviewGenerationRetirement(t.Context(), id)
	if err != nil {
		t.Fatal("generation retirement review failed", id, err)
	}
	if _, err := client.RetireDiskGeneration(t.Context(), id, GenerationRetirementRequest{RequestID: request, ReviewSHA256: review.SHA256}); err != nil {
		t.Fatal("generation retirement failed", id, err)
	}
}
