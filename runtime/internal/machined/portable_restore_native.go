package machined

import (
	"context"
	"errors"
	"os"
)

func (n nativeDisks) CopyPortableRoot(ctx context.Context, store StoragePool, origin diskOrigin, root RootDisk, source *os.File, approved string) (RootCopyEvidence, error) {
	if root.Stage != "ready" || !artifactDigestPattern.MatchString(approved) {
		return RootCopyEvidence{}, ErrPortableRestore
	}
	if _, err := n.InspectRoot(ctx, store, origin, root); err != nil {
		return RootCopyEvidence{}, err
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != root.CapacityBytes {
		return RootCopyEvidence{}, errors.Join(ErrPortableRestore, err)
	}
	name, err := rootVolumeName(n.storage.pool, root)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	destination, err := n.openVolume(ctx, name, root.CapacityBytes, volumeWriteExclusive)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = destination.Close() }()
	if _, err := n.InspectRoot(ctx, store, origin, root); err != nil {
		return RootCopyEvidence{}, err
	}
	result, err := copyRootBytesChecked(ctx, source, destination, root.CapacityBytes, approved)
	if err != nil {
		return result, err
	}
	if _, err := n.InspectRoot(ctx, store, origin, root); err != nil {
		return result, err
	}
	_, err = n.storage.command(ctx, "zpool", "sync", n.storage.pool.name())
	return result, err
}
func (n nativeDisks) PortableRootAllocated(ctx context.Context, store StoragePool, origin diskOrigin, root RootDisk) (uint64, error) {
	if _, err := n.InspectRoot(ctx, store, origin, root); err != nil {
		return 0, err
	}
	name, err := rootVolumeName(n.storage.pool, root)
	if err != nil {
		return 0, err
	}
	properties, err := n.storage.properties(ctx, name, "usedbydataset")
	if err != nil {
		return 0, err
	}
	used, err := zfsNumber(properties["usedbydataset"].value)
	if err != nil {
		return 0, err
	}
	if root.CapacityBytes < 1 {
		return 0, ErrPortableRestore
	}
	return min(used, uint64(root.CapacityBytes)), nil
}

func (n nativeDisks) CopyPortableData(ctx context.Context, store StoragePool, data DataVolume, source *os.File, approved string) (RootCopyEvidence, error) {
	if validateDataVolume(data) != nil || data.Stage != "ready" || !artifactDigestPattern.MatchString(approved) {
		return RootCopyEvidence{}, ErrPortableRestore
	}
	if _, err := n.InspectDataVolume(ctx, store, data); err != nil {
		return RootCopyEvidence{}, err
	}
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != data.CapacityBytes {
		return RootCopyEvidence{}, portableRestoreError(err)
	}
	name, err := dataVolumeName(n.storage.pool, data)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	destination, err := n.openVolume(ctx, name, data.CapacityBytes, volumeWriteExclusive)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = destination.Close() }()
	if _, err := n.InspectDataVolume(ctx, store, data); err != nil {
		return RootCopyEvidence{}, err
	}
	result, err := copyRootBytesChecked(ctx, source, destination, data.CapacityBytes, approved)
	if err != nil {
		return result, err
	}
	if _, err := n.InspectDataVolume(ctx, store, data); err != nil {
		return result, err
	}
	_, err = n.storage.command(ctx, "zpool", "sync", n.storage.pool.name())
	return result, err
}

func (n nativeDisks) PortableDataAllocated(ctx context.Context, store StoragePool, data DataVolume) (uint64, error) {
	if validateDataVolume(data) != nil || data.Stage != "ready" {
		return 0, ErrPortableRestore
	}
	if _, err := n.InspectDataVolume(ctx, store, data); err != nil {
		return 0, err
	}
	name, err := dataVolumeName(n.storage.pool, data)
	if err != nil {
		return 0, err
	}
	properties, err := n.storage.properties(ctx, name, "usedbydataset")
	if err != nil {
		return 0, err
	}
	used, err := zfsNumber(properties["usedbydataset"].value)
	if err != nil {
		return 0, err
	}
	if data.CapacityBytes < 1 {
		return 0, ErrPortableRestore
	}
	return min(used, uint64(data.CapacityBytes)), nil
}
