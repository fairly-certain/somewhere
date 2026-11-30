package machined

import (
	"context"
	"errors"
	"fmt"
)

// The caller retains exclusive suspension ownership and a stopped source. New
// referenced blocks or removed blocks both refuse restoration; written@ alone
// does not detect a root that discarded blocks after the saved checkpoint.
func (n nativeDisks) VerifyCheckpointRoot(ctx context.Context, store StoragePool, item RootCheckpoint) error {
	if _, err := n.InspectCheckpoint(ctx, store, item); err != nil {
		return err
	}
	root, err := rootVolumeName(n.storage.pool, item.Root)
	if err != nil {
		return err
	}
	snapshot, err := checkpointName(n.storage.pool, item)
	if err != nil {
		return err
	}
	if err := n.verifySnapshotContents(ctx, root, snapshot, item.ID, item.Root.GUID, item.SnapshotGUID); err != nil {
		return err
	}
	_, err = n.InspectCheckpoint(ctx, store, item)
	return err
}

// Compare both newly written and removed referenced blocks before granting
// execution. A read-only inspection never rewinds or repairs a changed disk.
// checkpointMetadataWriteTolerance is the most a volume may show as written
// since its checkpoint while holding no new guest data: ZFS 2.4 counts the
// intent-log claim it writes when the pool is imported after a host reboot,
// one 8 KiB block on every suspended volume, under written@. Guest writes
// change referenced bytes and exceed this; the referenced check still holds.
const checkpointMetadataWriteTolerance = 16 << 10

func (n nativeDisks) verifySnapshotContents(ctx context.Context, volume, snapshot, snapshotID, volumeGUID, snapshotGUID string) error {
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return err
	}
	written := "written@forge-" + snapshotID
	current, err := n.storage.properties(ctx, volume, "guid", written, "referenced")
	if err != nil {
		return err
	}
	saved, err := n.storage.properties(ctx, snapshot, "guid", "referenced")
	if err != nil {
		return err
	}
	changed, err := zfsNumber(current[written].value)
	if err != nil {
		return errors.Join(ErrResume, err)
	}
	switch {
	case changed > checkpointMetadataWriteTolerance:
		return errors.Join(ErrResume, fmt.Errorf("the root volume was written since checkpoint %s: %s changed; the saved RAM no longer matches the disk", snapshotID, gib(changed)))
	case current["guid"].value != volumeGUID:
		return errors.Join(ErrResume, errors.New("the root volume's identity differs from the checkpoint's"))
	case saved["guid"].value != snapshotGUID:
		return errors.Join(ErrResume, errors.New("the checkpoint snapshot's identity differs from its record"))
	}
	before, err := zfsNumber(saved["referenced"].value)
	if err != nil {
		return err
	}
	after, err := zfsNumber(current["referenced"].value)
	if err != nil {
		return errors.Join(ErrResume, err)
	}
	if before != after {
		return errors.Join(ErrResume, fmt.Errorf("the root volume references %s while checkpoint %s references %s", gib(after), snapshotID, gib(before)))
	}
	return nil
}
func (n nativeDisks) VerifyStorageGeneration(ctx context.Context, store StoragePool, g DiskGeneration) error {
	if validateDiskGeneration(g) != nil || g.Stage != "ready" {
		return ErrResume
	}
	for i, s := range g.Snapshots {
		if _, err := n.InspectStorageSnapshot(ctx, store, g, i); err != nil {
			return err
		}
		volume, err := machineVolumeName(n.storage.pool, g.Layout.Storage.Volumes[i].ID, g.Machine.ID)
		if err != nil {
			return err
		}
		snapshot, err := storageSnapshotName(n.storage.pool, g, i)
		if err != nil {
			return err
		}
		if err := n.verifySnapshotContents(ctx, volume, snapshot, s.ID, g.Layout.Storage.Volumes[i].GUID, s.GUID); err != nil {
			return err
		}
		if _, err := n.InspectStorageSnapshot(ctx, store, g, i); err != nil {
			return err
		}
	}
	return nil
}
