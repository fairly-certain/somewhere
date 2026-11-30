package machined

import (
	"context"
	"errors"
)

const restoreSnapshotProperty = "dev.fairlycertain.somewhere:restore-snapshot"

func restoreScratchName(pool zfsPoolName, item RootRestore) (string, error) {
	if err := validateRootRestore(item); err != nil {
		return "", err
	}
	return pool.name() + "/states/restore-" + item.ID, nil
}

func restoreReader(item RootRestore) checkpointReader {
	return checkpointReader{ID: item.ID, Purpose: "restore", Source: item.Source, GUID: item.ScratchGUID}
}
func (n nativeDisks) checkRestoreScratch(ctx context.Context, store StoragePool, item RootRestore) error {
	if validateRootRestore(item) != nil {
		return ErrRootRestore
	}
	_, err := n.inspectCheckpointReader(ctx, store, restoreReader(item))
	return err
}
func (n nativeDisks) PrepareRestoreSource(ctx context.Context, store StoragePool, origin diskOrigin, item RootRestore) (checkpointReaderState, error) {
	if validateRootRestore(item) != nil || item.Stage != "preparing" && item.Stage != "copying" {
		return checkpointReaderState{}, ErrRootRestore
	}
	if _, err := n.InspectRoot(ctx, store, origin, item.Root); err != nil {
		return checkpointReaderState{}, err
	}
	return n.prepareCheckpointReader(ctx, store, restoreReader(item))
}

func (n nativeDisks) CopyRestoredRoot(ctx context.Context, store StoragePool, origin diskOrigin, item RootRestore) (RootCopyEvidence, error) {
	if validateRootRestore(item) != nil || item.Stage != "copying" {
		return RootCopyEvidence{}, ErrRootRestore
	}
	if err := n.room(ctx, item.Root.CapacityBytes); err != nil {
		return RootCopyEvidence{}, err
	}
	name, err := restoreScratchName(n.storage.pool, item)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	if err := n.checkRestoreScratch(ctx, store, item); err != nil {
		return RootCopyEvidence{}, err
	}
	if _, err := n.InspectRoot(ctx, store, origin, item.Root); err != nil {
		return RootCopyEvidence{}, err
	}
	source, err := n.openVolume(ctx, name, item.Root.CapacityBytes, volumeReadExclusive)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = source.Close() }()
	rootName, err := rootVolumeName(n.storage.pool, item.Root)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	destination, err := n.openVolume(ctx, rootName, item.Root.CapacityBytes, volumeWriteExclusive)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = destination.Close() }()
	if err := n.checkRestoreScratch(ctx, store, item); err != nil {
		return RootCopyEvidence{}, err
	}
	if _, err := n.InspectRoot(ctx, store, origin, item.Root); err != nil {
		return RootCopyEvidence{}, err
	}
	data := make([]byte, 1024)
	if _, err := source.ReadAt(data, 1024); err != nil {
		return RootCopyEvidence{}, err
	}
	clean, err := inspectExt4Superblock(data, item.Root.CapacityBytes)
	if err != nil || clean != item.SourceFilesystem {
		return RootCopyEvidence{}, errors.Join(ErrRootRestore, err)
	}
	result, err := copyRootBytes(ctx, source, destination, item.Root.CapacityBytes)
	if err != nil {
		return result, err
	}
	if err := n.checkRestoreScratch(ctx, store, item); err != nil {
		return result, err
	}
	if _, err := n.InspectRoot(ctx, store, origin, item.Root); err != nil {
		return result, err
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return result, err
	}
	return result, nil
}

func (n nativeDisks) CleanupRestoreSource(ctx context.Context, store StoragePool, item RootRestore) error {
	if validateRootRestore(item) != nil {
		return ErrRootRestore
	}
	return n.cleanupCheckpointReader(ctx, store, restoreReader(item))
}
