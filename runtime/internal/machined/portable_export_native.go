package machined

import (
	"context"
	"errors"
	"os"
)

func exportReader(item PortableExport, index int) checkpointReader {
	state := item.volumeProgress(index)
	return checkpointReader{ID: state.ReaderID, Purpose: "backup", Source: item.Source, Disks: item.Disks, Index: index, GUID: state.ScratchGUID}
}
func (n nativeDisks) PrepareExportSource(ctx context.Context, store StoragePool, item PortableExport, index int) (checkpointReaderState, error) {
	if validatePortableExport(item) != nil || index < 0 || index >= len(item.Storage.Volumes) || item.Stage != "preparing" && item.Stage != "copying" {
		return checkpointReaderState{}, ErrPortableExport
	}
	return n.prepareCheckpointReader(ctx, store, exportReader(item, index))
}
func (n nativeDisks) CopyExportVolume(ctx context.Context, store StoragePool, item PortableExport, index int, destination *os.File) (RootCopyEvidence, error) {
	if validatePortableExport(item) != nil || index < 0 || index >= len(item.Storage.Volumes) || item.Stage != "copying" {
		return RootCopyEvidence{}, ErrPortableExport
	}
	reader := exportReader(item, index)
	source, err := n.openCheckpointReader(ctx, store, reader)
	if err != nil {
		return RootCopyEvidence{}, err
	}
	defer func() { _ = source.Close() }()
	volume := item.Storage.Volumes[index]
	if volume.Role == "root" {
		data := make([]byte, 1024)
		if _, err := source.ReadAt(data, 1024); err != nil {
			return RootCopyEvidence{}, err
		}
		clean, err := inspectExt4Superblock(data, volume.Bytes)
		if err != nil || !exportFilesystemMatches(item.volumeProgress(index).Filesystem, clean) {
			return RootCopyEvidence{}, errors.Join(ErrPortableExport, err)
		}
	}
	result, err := copyRootBytes(ctx, source, destination, volume.Bytes)
	if err != nil {
		return result, err
	}
	if _, err := n.inspectCheckpointReader(ctx, store, reader); err != nil {
		return result, err
	}
	return result, nil
}
func (n nativeDisks) CleanupExportSource(ctx context.Context, store StoragePool, item PortableExport, index int) error {
	if validatePortableExport(item) != nil || index < 0 || index >= len(item.Storage.Volumes) || item.Stage != "cleanup" {
		return ErrPortableExport
	}
	return n.cleanupCheckpointReader(ctx, store, exportReader(item, index))
}
