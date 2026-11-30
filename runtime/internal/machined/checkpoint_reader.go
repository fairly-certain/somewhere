package machined

import (
	"context"
	"errors"
	"os"
)

type checkpointReaderState struct {
	GUID       string
	Filesystem CleanRoot
}

// checkpointReader owns only a scratch reader of an immutable checkpoint.
// Restore and export keep their separate journals and destination policies.
type checkpointReader struct {
	ID      string
	Purpose string
	Source  RootCheckpoint
	Disks   *DiskGeneration
	Index   int
	GUID    string
}

func (r checkpointReader) name(pool zfsPoolName) (string, error) {
	if !importIDPattern.MatchString(r.ID) || r.Purpose != "restore" && r.Purpose != "backup" || r.GUID != "" && !validDiskGUID(r.GUID) {
		return "", ErrStorageConflict
	}
	if _, err := r.origin(pool); err != nil {
		return "", err
	}
	return pool.name() + "/states/" + r.Purpose + "-" + r.ID, nil
}
func (r checkpointReader) snapshotProperty() string {
	if r.Purpose == "restore" {
		return restoreSnapshotProperty
	}
	return "dev.fairlycertain.somewhere:backup-snapshot"
}
func (n nativeDisks) inspectCheckpointReader(ctx context.Context, store StoragePool, reader checkpointReader) (diskVolume, error) {
	name, err := reader.name(n.storage.pool)
	if err != nil {
		return diskVolume{}, err
	}
	if err := n.parent(ctx, store, "states"); err != nil {
		return diskVolume{}, err
	}
	origin, err := reader.origin(n.storage.pool)
	if err != nil {
		return diskVolume{}, err
	}
	volume, err := n.volume(ctx, name, store, reader.ID, reader.Purpose+"-source", origin.machine.Spec.ImageSHA256, origin.machine.ID)
	if err != nil {
		return diskVolume{}, err
	}
	if volume.Readonly || volume.OriginGUID != origin.snapshotName || volume.Bytes != origin.volume.Bytes || volume.GUID == origin.volume.GUID || reader.GUID != "" && volume.GUID != reader.GUID {
		return diskVolume{}, ErrStorageConflict
	}
	properties, err := n.storage.properties(ctx, name, reader.snapshotProperty())
	if err != nil || properties[reader.snapshotProperty()] != (zfsProperty{origin.snapshotGUID, "local"}) {
		return diskVolume{}, errors.Join(ErrStorageConflict, err)
	}
	if err := n.verifyReaderSource(ctx, store, reader); err != nil {
		return diskVolume{}, err
	}
	return volume, nil
}
func (n nativeDisks) prepareCheckpointReader(ctx context.Context, store StoragePool, reader checkpointReader) (checkpointReaderState, error) {
	name, err := reader.name(n.storage.pool)
	if err != nil {
		return checkpointReaderState{}, err
	}
	origin, err := reader.origin(n.storage.pool)
	if err != nil {
		return checkpointReaderState{}, err
	}
	if err := n.verifyReaderSource(ctx, store, reader); err != nil {
		return checkpointReaderState{}, err
	}
	if err := n.parent(ctx, store, "states"); err != nil {
		return checkpointReaderState{}, err
	}
	exists, err := n.storage.datasetExists(ctx, name)
	if err != nil {
		return checkpointReaderState{}, err
	}
	if !exists {
		if reader.GUID != "" {
			return checkpointReaderState{}, errors.New("retained checkpoint reader is missing")
		}
		if err := n.room(ctx, origin.volume.Bytes); err != nil {
			return checkpointReaderState{}, err
		}

		// Never create a readonly zvol minor on this host. The descriptor below
		// grants read-only access after checking the writable clone's identities.
		_, err = n.storage.command(ctx, "zfs", "clone", "-o", storageOwnerProperty+"="+store.ID,
			"-o", storageRoleProperty+"="+reader.Purpose+"-source", "-o", diskResourceProperty+"="+reader.ID,
			"-o", diskMachineProperty+"="+origin.machine.ID, "-o", diskImageProperty+"="+origin.machine.Spec.ImageSHA256,
			"-o", reader.snapshotProperty()+"="+origin.snapshotGUID, "-o", "refreservation=none", "-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden", origin.snapshotName, name)
		if err != nil {
			return checkpointReaderState{}, err
		}
	}
	observed, err := n.inspectCheckpointReader(ctx, store, reader)
	if err != nil {
		return checkpointReaderState{}, err
	}
	result := checkpointReaderState{GUID: observed.GUID}
	reader.GUID = observed.GUID
	device, err := n.openCheckpointReader(ctx, store, reader)
	if err != nil {
		return result, err
	}
	defer func() { _ = device.Close() }()
	if origin.volume.Role != "root" {
		return result, nil
	}
	data := make([]byte, 1024)
	if _, err := device.ReadAt(data, 1024); err != nil {
		return result, err
	}
	result.Filesystem, err = inspectExt4Superblock(data, origin.volume.Bytes)
	return result, err
}
func (n nativeDisks) openCheckpointReader(ctx context.Context, store StoragePool, reader checkpointReader) (*os.File, error) {
	name, err := reader.name(n.storage.pool)
	if err != nil {
		return nil, err
	}
	if _, err := n.inspectCheckpointReader(ctx, store, reader); err != nil {
		return nil, err
	}
	origin, err := reader.origin(n.storage.pool)
	if err != nil {
		return nil, err
	}
	device, err := n.openVolume(ctx, name, origin.volume.Bytes, volumeReadExclusive)
	if err != nil {
		return nil, err
	}
	if _, err := n.inspectCheckpointReader(ctx, store, reader); err != nil {
		_ = device.Close()
		return nil, err
	}
	return device, nil
}
func (n nativeDisks) cleanupCheckpointReader(ctx context.Context, store StoragePool, reader checkpointReader) error {
	name, err := reader.name(n.storage.pool)
	if err != nil {
		return err
	}
	if err := n.parent(ctx, store, "states"); err != nil {
		return err
	}
	exists, err := n.storage.datasetExists(ctx, name)
	if err != nil || !exists {
		return err
	}
	if _, err := n.inspectCheckpointReader(ctx, store, reader); err != nil {
		return err
	}
	// Retain the source and all foreign children/snapshots. No recursive/forced
	// deletion and no deletion by pathname without the retained ownership proof.
	if _, err := n.storage.command(ctx, "zfs", "destroy", name); err != nil {
		return err
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return err
	}
	exists, err = n.storage.datasetExists(ctx, name)
	if err != nil || exists {
		return errors.Join(ErrStorageConflict, err)
	}
	return nil
}
