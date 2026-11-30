package machined

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

// Like admittedRestoreMetadata, this begins at the archive/catalog boundary.
// It provides no destination allocations, identities or copy receipts.
func admittedCompleteRestoreMetadata(t *testing.T, r *Registry, m Machine, actor uint32) PortableImport {
	t.Helper()
	source := admittedRestoreMetadata(t, r, m, actor)
	a := &source.Archive
	a.Manifest.Schema = 2
	for i, id := range []string{"4", "5"} {
		v := runtimebackup.Volume{ID: strings.Repeat(id, 32), Role: "data", SourceGUID: []string{"456", "789"}[i], Bytes: 32 << 20}
		a.Manifest.Volumes = append(a.Manifest.Volumes, v)
		a.Members = append(a.Members, runtimebackup.Member{Name: "volumes/" + v.ID + ".raw", Bytes: v.Bytes, SHA256: strings.Repeat(id, 64)})
	}
	a.Manifest.Storage = &runtimebackup.StorageLayout{LayoutID: strings.Repeat("6", 32), GenerationID: strings.Repeat("9", 32), Attachments: []runtimebackup.Attachment{
		{VolumeID: a.Manifest.Volumes[0].ID, CheckpointID: strings.Repeat("a", 32), SnapshotGUID: "91001"},
		{VolumeID: a.Manifest.Volumes[2].ID, Key: "containers", CheckpointID: strings.Repeat("b", 32), SnapshotGUID: "91002"},
		{VolumeID: a.Manifest.Volumes[1].ID, Key: "database", CheckpointID: strings.Repeat("c", 32), SnapshotGUID: "91003"},
	}}
	if a.Validate() != nil {
		t.Fatal("invalid complete restore fixture")
	}
	raw, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_imports SET record=? WHERE id=?", raw, source.ID); err != nil {
		t.Fatal(err)
	}
	return source
}

func TestCompleteRestoreReservesEveryDestinationAtomicallyBeforeNativeEffects(t *testing.T) {
	t.Parallel()
	r, m, _, disks, _ := diskRegistry(t)
	defer func() { _ = r.Close() }()
	source := admittedCompleteRestoreMetadata(t, r, m, uint32(os.Geteuid()))
	client := registryTestClient(t, r)
	defer client.Close()
	review, err := client.ReviewPortableRestore(t.Context(), source.ID)
	if err != nil || review.RequiredPoolBytes != source.Archive.Manifest.Volumes[0].Bytes+64<<20+8192+1<<30 {
		t.Fatal("complete review omitted data allocations", review, err)
	}
	q := PortableRestoreRequest{ImportID: source.ID, RequestID: strings.Repeat("d", 32), Name: "complete-destination", StorageLayoutID: source.Archive.Manifest.Storage.LayoutID}
	transport := client.http.Transport
	client.http.Transport = withoutRuntimeCapability(transport, storageDeviceIdentityCapability)
	if _, err := client.RestorePortableBackup(t.Context(), q); err == nil {
		t.Fatal("older runtime without device identity proof accepted a complete restore")
	}
	var restoreCount int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM portable_restores").Scan(&restoreCount); err != nil || restoreCount != 0 || len(disks.roots) != 0 || len(disks.data) != 0 {
		t.Fatal("missing device identity capability crossed the restore intent boundary", restoreCount, err)
	}
	client.http.Transport = transport
	old := q
	old.StorageLayoutID = ""
	if _, err := r.reservePortableRestore(t.Context(), old, source.ActorUID); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("older request selected complete storage implicitly", err)
	}
	item, err := r.reservePortableRestore(t.Context(), q, source.ActorUID)
	if err != nil {
		t.Fatal(err)
	}
	item.Stage = "defining"
	if err := r.savePortableRestore(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.ExecContext(t.Context(), "CREATE TRIGGER deny_restore_member BEFORE INSERT ON portable_restore_volumes WHEN NEW.position=2 BEGIN SELECT RAISE(ABORT,'map unavailable'); END"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.definePortableMachine(t.Context(), item); err == nil {
		t.Fatal("partial destination map committed")
	}
	var count int
	if err := r.db.QueryRowContext(t.Context(), "SELECT count(*) FROM machines WHERE request_id=?", item.ID).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed map left an orphan machine", count, err)
	}
	if _, err := r.db.ExecContext(t.Context(), "DROP TRIGGER deny_restore_member"); err != nil {
		t.Fatal(err)
	}
	item, err = r.definePortableMachine(t.Context(), item)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := r.portableRestore(t.Context(), item.ID, source.ActorUID)
	if err != nil || !reflect.DeepEqual(item, retained) {
		t.Fatal("definition did not retain the exact complete map", err)
	}
	if err := r.checkPortableRelation(t.Context(), retained); err != nil {
		t.Fatal(err)
	}
	if len(retained.Volumes) != 3 || retained.Volumes[1].SourceID != source.Archive.Manifest.Volumes[2].ID || len(disks.roots) != 0 || len(disks.data) != 0 {
		t.Fatal("intent changed order or performed disk effects")
	}
	if _, err := client.PrepareRootDisk(t.Context(), item.Machine.ID); err == nil {
		t.Fatal("public root preparation escaped the restore owner")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restore_volumes SET destination_id=? WHERE restore_id=? AND position=1", strings.Repeat("e", 32), item.ID); err == nil {
		t.Fatal("destination mapping was mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restores SET storage_layout_id=? WHERE id=?", strings.Repeat("e", 32), item.ID); err == nil {
		t.Fatal("destination layout plan was mutable")
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restore_volumes SET destination_guid='999',data_id=destination_id WHERE restore_id=? AND position=1", item.ID); err == nil {
		t.Fatal("relational acknowledgement accepted an absent allocation")
	}
	root, err := r.prepareRootDiskIDLocked(t.Context(), item.Machine.ID, source.ActorUID, item.Volumes[0].DestinationID)
	if err != nil {
		t.Fatal("complete root allocation", err)
	}
	item.Root = &root
	if err := r.savePortableRestore(t.Context(), item); err != nil {
		t.Fatal("complete root acknowledgement", err)
	}
	for i := 1; i < len(item.Volumes); i++ {
		data, err := r.preparePortableData(t.Context(), item, i)
		if err != nil {
			t.Fatal("complete data allocation", i, err)
		}
		item.Volumes[i].Data = &data
		if err := r.savePortableRestore(t.Context(), item); err != nil {
			t.Fatal("complete data acknowledgement", i, err)
		}
	}
	if err := r.checkPortableRelation(t.Context(), item); err != nil {
		t.Fatal("complete allocation bindings", err)
	}
	item.Stage = "copying"
	if err := r.savePortableRestore(t.Context(), item); err != nil {
		t.Fatal(err)
	}
	if err := r.publishPortableRestoreLayout(t.Context(), &item); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("uncopied disks acquired a storage head", err)
	}
	if head, err := r.StorageHead(t.Context(), item.Machine.ID); err != nil || head.Layout != nil {
		t.Fatal("uncopied disks published a storage head", err)
	}
	if _, err := r.db.ExecContext(t.Context(), "UPDATE portable_restores SET stage='ready' WHERE id=?", item.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.PrepareDataVolume(t.Context(), item.Machine.ID, DataVolumeRequest{RequestID: strings.Repeat("f", 32), Key: "extra", CapacityBytes: 32 << 20}, source.ActorUID); !errors.Is(err, ErrPortableRestore) {
		t.Fatal("corrupt ready state unlocked public storage", err)
	}
}
