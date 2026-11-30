package machined

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Formatting/preparation replies and native clean filesystem data are declared
// inputs here. The actual builder/layout/seal owners, Unix API, SQLite graph,
// snapshot intent/progress and restart are exercised; no real VMM or ZFS runs.
func completeCaptureFixture(t *testing.T, withData bool) (*Registry, BuilderSealReservation, *captureExitHost, *diskHostDouble, string, Machine) {
	t.Helper()
	r, ordinary, physical, _, _, _, directory := networkedCanaryRegistry(t)
	failed, contacts := false, 0
	base := completeRestoreLaunch{physical}
	q := BuilderStorageRequest{RequestID: strings.Repeat("a", 32), Spec: ordinary.Spec, Data: []BuilderStorageDisk{{Key: "database", CapacityBytes: 32 << 20}, {Key: "containers", CapacityBytes: 32 << 20}}}
	if !withData {
		q.Data = nil
	}
	r.launcher = copiedIdentityGuestHost(t, base, directory, &failed, &contacts, len(q.Data)+1)
	q.Spec.Name, q.Spec.CPUs, q.Spec.MemoryMiB = "capture-complete", 3, 768
	actor := uint32(os.Geteuid())
	b, err := r.CreateBuilderStorage(t.Context(), q, actor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), b.Machine.ID, strings.Repeat("b", 32), actor); err != nil {
		t.Fatal(err)
	}
	seal, err := r.ReserveCompleteBuilderSeal(t.Context(), b.Machine.ID, strings.Repeat("c", 32), b.LayoutID, actor)
	if err != nil {
		t.Fatal(err)
	}
	attempt, err := r.preparationSource(t.Context(), seal)
	if err != nil {
		t.Fatal(err)
	}
	storage, err := r.inspectSealingStorage(t.Context(), seal, attempt)
	if err != nil {
		t.Fatal(err)
	}
	binding, _, err := preparationRecipe(seal, storage)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	prepared := BuilderSealPreparation{Storage: storage, ReservationID: seal.ID, Binding: binding, ActorUID: actor, Stage: "prepared", Receipt: &GuestPreparationReceipt{Schema: 1, Binding: binding, Clusters: []PreparedCluster{}}, CreatedAt: now, UpdatedAt: now}
	if err := r.savePreparation(t.Context(), prepared, true); err != nil {
		t.Fatal(err)
	}
	if _, err := r.StopMachine(t.Context(), b.Machine.ID, false, actor); err != nil {
		t.Fatal(err)
	}
	host := &captureExitHost{launchHost: base, exit: ExitStatus{AttemptID: seal.AttemptID, MachineID: seal.Machine.ID, HostBootID: seal.HostBootID, InvocationID: seal.InvocationID, Available: true, Result: "success", Code: "exited", Status: "0"}}
	r.launcher = host
	disks := r.diskHost.(*diskHostDouble)
	disks.cleanRoot = CleanRoot{UUID: strings.Repeat("1", 32), Bytes: seal.Root.CapacityBytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("2", 64)}
	disks.cleanData = map[string]CleanRoot{}
	for _, fs := range b.Filesystems {
		disks.cleanData[fs.VolumeID] = CleanRoot{UUID: fs.UUID, Bytes: fs.Bytes, BlockSize: 4096, SuperblockSHA256: strings.Repeat("3", 64)}
	}
	return r, seal, host, disks, directory, ordinary
}

func TestCompleteBuilderCaptureUnixRetainsEverySnapshotAndCertificateAcrossRecovery(t *testing.T) {
	t.Parallel()
	r, seal, host, disks, state, _ := completeCaptureFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer func() { client.Close() }()
	layout := seal.Storage.LayoutID
	capture := func() (BuilderSealCapture, error) {
		return client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, layout)
	}
	empty := func() {
		t.Helper()
		var count int
		if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM disk_generations)+(SELECT count(*) FROM disk_generation_members)+(SELECT count(*) FROM builder_seal_captures)").Scan(&count); err != nil || count != 0 || disks.storageSnapshotCreates != 0 {
			t.Fatal("refused complete capture retained partial intent or native snapshots", count, disks.storageSnapshotCreates, err)
		}
	}
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, completeBuilderCaptureCapability)
	if _, err := capture(); err == nil {
		t.Fatal("old runtime accepted complete capture")
	}
	empty()
	client.http.Transport = transport
	if _, err := client.CaptureBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("legacy capture accepted complete seal")
	}
	empty()
	if _, err := client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, strings.Repeat("f", 32)); err == nil {
		t.Fatal("wrong layout acquired capture intent")
	}
	empty()
	for _, failure := range []string{"dirty-data", "wrong-uuid", "wrong-capacity", "failed-exit"} {
		var volume string
		for id := range disks.cleanData {
			volume = id
			break
		}
		pristine := disks.cleanData[volume]
		savedExit := host.exit
		switch failure {
		case "dirty-data":
			disks.cleanDataError = errUncleanRoot
		case "wrong-uuid":
			changed := pristine
			changed.UUID = strings.Repeat("e", 32)
			disks.cleanData[volume] = changed
		case "wrong-capacity":
			changed := pristine
			changed.Bytes += 4096
			disks.cleanData[volume] = changed
		case "failed-exit":
			host.exit.Status = "1"
		}
		if _, err := capture(); err == nil {
			t.Fatal("unsafe source received complete capture intent", failure)
		}
		empty()
		disks.cleanDataError = nil
		disks.cleanData[volume] = pristine
		host.exit = savedExit
	}
	for _, trigger := range []string{
		"CREATE TRIGGER deny_complete_members BEFORE INSERT ON disk_generation_members WHEN NEW.position=2 BEGIN SELECT RAISE(ABORT,'map unavailable');END",
		"CREATE TRIGGER deny_complete_certificate BEFORE INSERT ON builder_seal_captures BEGIN SELECT RAISE(ABORT,'capture unavailable');END",
	} {
		if _, err := r.db.ExecContext(t.Context(), trigger); err != nil {
			t.Fatal(err)
		}
		if _, err := capture(); err == nil {
			t.Fatal("partial generation/certificate map returned success")
		}
		empty()
		name := "deny_complete_members"
		if strings.Contains(trigger, "deny_complete_certificate") {
			name = "deny_complete_certificate"
		}
		if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER "+name); err != nil {
			t.Fatal(err)
		}
	}
	disks.storageSnapshotHook = func(g DiskGeneration, _ int) {
		var members, certificate int
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM disk_generation_members WHERE generation_id=?", g.ID).Scan(&members); err != nil || members != 3 {
			t.Error("snapshot preceded complete member intent", members, err)
		}
		if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM builder_seal_captures WHERE reservation_id=? AND disk_generation_id=? AND stage='planned'", seal.ID, g.ID).Scan(&certificate); err != nil || certificate != 1 {
			t.Error("snapshot preceded its complete capture certificate", certificate, err)
		}
	}
	disks.fail = "storage-snapshot"
	if _, err := capture(); err == nil || disks.storageSnapshotCreates != 1 {
		t.Fatal("lost native reply did not retain one snapshot", err, disks.storageSnapshotCreates)
	}
	items, err := client.BuilderSealCaptures(t.Context())
	if err != nil || len(items) != 1 || items[0].Complete == nil || items[0].Stage != "planned" {
		t.Fatal("partial complete capture lost its owner", err)
	}
	partial := items[0]
	generations, err := client.DiskGenerations(t.Context())
	if err != nil || len(generations) != 1 || generations[0].SealID != seal.ID || generations[0].Snapshots[0].GUID != "" || generations[0].Stage != "planned" {
		t.Fatal("unacknowledged snapshot became ready or lost seal ownership", err)
	}
	original := generations[0]
	if original.Machine.Spec.CPUs != 3 || original.Machine.Spec.MemoryMiB != 768 || original.Layout.ID != layout || len(original.Snapshots) != 3 {
		t.Fatal("capture lost complete layout/resources", original)
	}
	if _, err := client.AbandonBuilderSeal(t.Context(), seal.ID); err == nil {
		t.Fatal("partial complete capture released its sealing fence")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE disk_generations SET owner_seal_id=NULL WHERE id=?", original.ID); err == nil {
		t.Fatal("complete generation lost immutable seal ownership")
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_data_ack BEFORE UPDATE ON disk_generation_members WHEN NEW.position=1 AND NEW.snapshot_guid IS NOT NULL BEGIN SELECT RAISE(ABORT,'lost data ack');END"); err != nil {
		t.Fatal(err)
	}
	disks.fail = ""
	if _, err := capture(); err == nil || disks.storageSnapshotCreates != 2 {
		t.Fatal("lost per-data acknowledgement did not retain exact progress", err, disks.storageSnapshotCreates)
	}
	generations, err = client.DiskGenerations(t.Context())
	if err != nil || generations[0].Snapshots[0].GUID == "" || generations[0].Snapshots[1].GUID != "" {
		t.Fatal("per-disk progress was not independently durable", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_data_ack"); err != nil {
		t.Fatal(err)
	}
	storage, identities := r.storage, r.identities
	client.Close()
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err = OpenRegistry(t.Context(), state)
	if err != nil {
		t.Fatal(err)
	}
	r.storage, r.identities, r.diskHost, r.launcher = storage, identities, disks, host
	client = registryTestClient(t, r)
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_complete_ready BEFORE UPDATE ON disk_generations WHEN NEW.stage='ready' BEGIN SELECT RAISE(ABORT,'generation ready lost');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := capture(); err == nil || disks.storageSnapshotCreates != 3 {
		t.Fatal("lost generation-ready acknowledgement reported capture", err, disks.storageSnapshotCreates)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_complete_ready;CREATE TRIGGER deny_capture_ready BEFORE UPDATE ON builder_seal_captures WHEN NEW.stage='captured' BEGIN SELECT RAISE(ABORT,'capture ready lost');END"); err != nil {
		t.Fatal(err)
	}
	if _, err := capture(); err == nil || disks.storageSnapshotCreates != 3 {
		t.Fatal("lost capture publication recreated snapshots or reported success", err)
	}
	generations, err = client.DiskGenerations(t.Context())
	if err != nil || generations[0].Stage != "ready" {
		t.Fatal("lost capture publication lost ready generation", err)
	}
	items, err = client.BuilderSealCaptures(t.Context())
	if err != nil || items[0].Stage != "planned" || !reflect.DeepEqual(items[0].Complete, partial.Complete) {
		t.Fatal("ready generation replaced its original complete certificate", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_capture_ready"); err != nil {
		t.Fatal(err)
	}
	ready, err := capture()
	if err != nil || ready.Stage != "captured" || ready.CheckpointID != "" || ready.Filesystem != (CleanRoot{}) || ready.Complete.GenerationID != original.ID || disks.storageSnapshotCreates != 3 {
		t.Fatal("complete capture did not recover original generation", ready, err)
	}
	replay, err := capture()
	if err != nil || !reflect.DeepEqual(replay, ready) || disks.storageSnapshotCreates != 3 {
		t.Fatal("completed capture replay changed source or recreated snapshots", err)
	}
	if _, err := client.CheckpointStorage(t.Context(), seal.Machine.ID, DiskGenerationRequest{RequestID: original.RequestID, LayoutID: layout}); err == nil {
		t.Fatal("standalone checkpoint consumed seal ownership")
	}
	if _, err := client.CloneDiskGeneration(t.Context(), GenerationCloneRequest{RequestID: strings.Repeat("d", 32), GenerationID: original.ID, Name: "unreviewed-builder-clone", CPUs: 3, MemoryMiB: 768}); err == nil {
		t.Fatal("standalone clone consumed sealed application data")
	}
	if _, err := client.ExportDiskGeneration(t.Context(), original.ID, strings.Repeat("e", 32)); err == nil {
		t.Fatal("standalone export consumed sealed application data")
	}
	if _, err := r.PrepareBaseGeneration(t.Context(), BaseGenerationRequest{RequestID: strings.Repeat("f", 32), CaptureID: seal.ID}, uint32(os.Geteuid())); err == nil {
		t.Fatal("complete capture became a root-only base candidate")
	}
	var created int
	if err := r.db.QueryRowContext(t.Context(), "SELECT (SELECT count(*) FROM root_checkpoints)+(SELECT count(*) FROM generation_clones)+(SELECT count(*) FROM portable_exports)+(SELECT count(*) FROM base_generations)").Scan(&created); err != nil || created != 0 {
		t.Fatal("refused standalone use left partial resources", created, err)
	}
	// Passive evidence checks must not touch native storage.
	verifications := disks.storageVerifications
	pristine, _ := json.Marshal(ready)
	for _, corruption := range []string{"data-uuid", "unknown-snapshot", "retargeted-storage"} {
		var corrupted BuilderSealCapture
		if err := json.Unmarshal(pristine, &corrupted); err != nil {
			t.Fatal(err)
		}
		switch corruption {
		case "data-uuid":
			corrupted.Complete.Filesystems[2].UUID = strings.Repeat("e", 32)
		case "retargeted-storage":
			corrupted.Complete.Storage.Binding.BuilderID = strings.Repeat("e", 32)
			corrupted.Binding.StorageSHA256 = sealingDigest(&corrupted.Complete.Storage)
		}
		encoded, _ := json.Marshal(corrupted)
		if corruption == "unknown-snapshot" {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &fields); err != nil {
				t.Fatal(err)
			}
			fields["unaccounted_snapshot"] = json.RawMessage(`"unowned"`)
			encoded, _ = json.Marshal(fields)
		}
		if _, err := r.db.ExecContext(t.Context(), "UPDATE builder_seal_captures SET record=? WHERE reservation_id=?", encoded, seal.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := client.BuilderSealCaptures(t.Context()); err == nil {
			t.Fatal("passive reader accepted a corrupted complete certificate", corruption)
		}
		if _, err := client.DiskGenerations(t.Context()); err == nil {
			t.Fatal("generation reader ignored its corrupted seal certificate", corruption)
		}
		var retained []byte
		if err := r.db.QueryRowContext(t.Context(), "SELECT record FROM builder_seal_captures WHERE reservation_id=?", seal.ID).Scan(&retained); err != nil || !reflect.DeepEqual(retained, encoded) || disks.storageVerifications != verifications {
			t.Fatal("passive corruption refusal repaired evidence or contacted native storage", err)
		}
	}
}

func TestCompleteCaptureNativeInspectionDoesNotBlockUnrelatedStop(t *testing.T) {
	t.Parallel()
	r, seal, _, disks, _, ordinary := completeCaptureFixture(t, true)
	defer func() { _ = r.Close() }()
	client := registryTestClient(t, r)
	defer client.Close()
	if _, err := client.StartMachine(t.Context(), ordinary.ID, strings.Repeat("d", 32)); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	disks.cleanDataHook = func(DataVolume) {
		select {
		case <-entered:
		default:
			close(entered)
			<-release
		}
	}
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	done := make(chan error, 1)
	go func() {
		_, err := client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, seal.Storage.LayoutID)
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("capture did not reach native data inspection")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := client.StopMachine(ctx, ordinary.ID, false); err != nil {
		t.Fatal("complete capture blocked an unrelated stop", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCompleteCaptureRechecksSourceAfterAllSnapshotAcknowledgements(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"clean-metadata", "volume-content", "exit"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			r, seal, host, disks, _, _ := completeCaptureFixture(t, true)
			defer func() { _ = r.Close() }()
			client := registryTestClient(t, r)
			defer client.Close()
			var volume string
			for id := range disks.cleanData {
				volume = id
				break
			}
			disks.storageSnapshotHook = func(_ DiskGeneration, index int) {
				if index != 2 {
					return
				}
				switch failure {
				case "clean-metadata":
					fs := disks.cleanData[volume]
					fs.SuperblockSHA256 = strings.Repeat("4", 64)
					disks.cleanData[volume] = fs
				case "volume-content":
					if disks.savedVolumeChanges == nil {
						disks.savedVolumeChanges = map[string]bool{}
					}
					disks.savedVolumeChanges[volume] = true
				case "exit":
					host.exit.Status = "1"
				}
			}
			if _, err := client.CaptureCompleteBuilderSeal(t.Context(), seal.ID, seal.Storage.LayoutID); err == nil {
				t.Fatal("changed source was acknowledged as a complete capture", failure)
			}
			items, err := client.BuilderSealCaptures(t.Context())
			if err != nil || len(items) != 1 || items[0].Stage != "planned" || disks.storageSnapshotCreates != 3 {
				t.Fatal("changed source lost its retained capture/snapshot graph", failure, err)
			}
			generations, err := client.DiskGenerations(t.Context())
			if err != nil || generations[0].Stage != "ready" {
				t.Fatal("failed source recheck replaced complete snapshot acknowledgements", failure, err)
			}
		})
	}
}
