package machined

import (
	"context"
	"errors"
)

type checkpointReaderOrigin struct {
	machine      Machine
	volume       PersistentVolume
	snapshotName string
	snapshotGUID string
}

func (r checkpointReader) origin(pool zfsPoolName) (checkpointReaderOrigin, error) {
	if r.Disks == nil {
		if r.Index != 0 || validateCheckpoint(r.Source) != nil || r.Source.Stage != "ready" {
			return checkpointReaderOrigin{}, ErrStorageConflict
		}
		name, err := checkpointName(pool, r.Source)
		return checkpointReaderOrigin{machine: r.Source.Machine, volume: rootStorage(r.Source.Root).Volumes[0], snapshotName: name, snapshotGUID: r.Source.SnapshotGUID}, err
	}
	if r.Source != (RootCheckpoint{}) || r.Purpose != "backup" || validateDiskGeneration(*r.Disks) != nil || r.Disks.Stage != "ready" || r.Disks.SuspensionID != "" || r.Disks.SealID != "" || r.Index < 0 || r.Index >= len(r.Disks.Snapshots) {
		return checkpointReaderOrigin{}, ErrStorageConflict
	}
	name, err := storageSnapshotName(pool, *r.Disks, r.Index)
	return checkpointReaderOrigin{machine: r.Disks.Machine, volume: r.Disks.Layout.Storage.Volumes[r.Index], snapshotName: name, snapshotGUID: r.Disks.Snapshots[r.Index].GUID}, err
}
func (n nativeDisks) verifyReaderSource(ctx context.Context, store StoragePool, reader checkpointReader) error {
	origin, err := reader.origin(n.storage.pool)
	if err != nil {
		return err
	}
	var guid string
	if reader.Disks == nil {
		guid, err = n.InspectCheckpoint(ctx, store, reader.Source)
	} else {
		guid, err = n.InspectStorageSnapshot(ctx, store, *reader.Disks, reader.Index)
	}
	if err != nil || guid != origin.snapshotGUID {
		return errors.Join(ErrStorageConflict, err)
	}
	return nil
}
