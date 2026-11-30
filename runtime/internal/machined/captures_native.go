package machined

import (
	"context"
	"errors"
	"strings"
)

// NewestStorageSnapshot names the newest snapshot of a capture's volume, by the
// transaction group that created it. A rollback is admitted only to it.
func (n nativeDisks) NewestStorageSnapshot(ctx context.Context, store StoragePool, p DiskGeneration, index int) (string, error) {
	if validateDiskGeneration(p) != nil || index < 0 || index >= len(p.Snapshots) || p.Layout.Storage.Volumes[index].StoreID != store.ID {
		return "", ErrDiskGeneration
	}
	source, err := machineVolumeName(n.storage.pool, p.Layout.Storage.Volumes[index].ID, p.Machine.ID)
	if err != nil {
		return "", err
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return "", err
	}
	output, err := n.storage.command(ctx, "zfs", "list", "-H", "-p", "-t", "snapshot", "-o", "name", "-s", "createtxg", "-d", "1", source)
	if err != nil {
		return "", err
	}
	newest := ""
	for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			newest = line
		}
	}
	if !strings.HasPrefix(newest, source+"@") {
		return "", errors.Join(ErrDiskGeneration, errors.New("volume "+source+" lists no snapshot"))
	}
	return newest, nil
}

// RollbackStorageSnapshot rolls one volume of a stopped machine back to its
// capture snapshot. It never passes -r: the storage refuses when a newer
// snapshot exists, so no other capture is destroyed. The snapshot's identity is
// checked before and after.
func (n nativeDisks) RollbackStorageSnapshot(ctx context.Context, store StoragePool, p DiskGeneration, index int) error {
	name, err := storageSnapshotName(n.storage.pool, p, index)
	if err != nil {
		return err
	}
	if guid, err := n.InspectStorageSnapshot(ctx, store, p, index); err != nil || guid != p.Snapshots[index].GUID {
		return errors.Join(ErrDiskGeneration, err)
	}
	if _, err := n.storage.command(ctx, "zfs", "rollback", name); err != nil {
		return err
	}
	if guid, err := n.InspectStorageSnapshot(ctx, store, p, index); err != nil || guid != p.Snapshots[index].GUID {
		return errors.Join(ErrDiskGeneration, err)
	}
	return nil
}
