package machined

import (
	"context"
	"errors"
	"reflect"
)

const portableGenerationExportCapability = "portable-disk-generation-exports"

func exportFilesystemMatches(expected *CleanRoot, actual CleanRoot) bool {
	if expected == nil {
		return actual == (CleanRoot{})
	}
	return *expected == actual
}

func (r *Registry) ReviewDiskGenerationExport(ctx context.Context, id string) (PortableExportReview, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	return r.reviewDiskGenerationExport(ctx, id)
}
func (r *Registry) reviewDiskGenerationExport(ctx context.Context, id string) (PortableExportReview, error) {
	g, err := r.diskGeneration(ctx, id)
	if err != nil || g.Stage != "ready" || g.SuspensionID != "" || g.SealID != "" {
		return PortableExportReview{}, errors.Join(ErrPortableExport, err)
	}
	selection := PortableExport{Disks: &g, Storage: g.Layout.Storage}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != g.Layout.Storage.Volumes[0].StoreID {
		return PortableExportReview{}, errors.Join(ErrPortableExport, err)
	}
	if err := r.inspectExportSource(ctx, *store, selection); err != nil {
		return PortableExportReview{}, err
	}
	return r.reviewExportArtifacts(ctx, selection)
}

func (r *Registry) inspectExportSource(ctx context.Context, store StoragePool, item PortableExport) error {
	if item.Disks == nil {
		source, err := r.rootCheckpoint(ctx, item.Source.ID)
		if err != nil || !reflect.DeepEqual(source, item.Source) {
			return errors.Join(ErrPortableExport, err)
		}
		if guid, err := r.diskHost.InspectCheckpoint(ctx, store, item.Source); err != nil || guid != item.Source.SnapshotGUID {
			return errors.Join(ErrPortableExport, err)
		}
		storage, err := r.PersistentStorage(ctx, item.Source.Machine.ID)
		if err != nil || !reflect.DeepEqual(storage, item.Storage) {
			return errors.Join(ErrPersistentStorage, err)
		}
		return nil
	}
	g, err := r.diskGeneration(ctx, item.Disks.ID)
	if err != nil || g.Stage != "ready" || g.SuspensionID != "" || g.SealID != "" || !reflect.DeepEqual(g, *item.Disks) || !reflect.DeepEqual(item.Storage, g.Layout.Storage) {
		return errors.Join(ErrPortableExport, err)
	}
	root, err := r.rootDisk(ctx, g.Machine.ID)
	if err != nil || root == nil || root.Stage != "ready" || rootStorage(*root).Volumes[0] != g.Layout.Storage.Volumes[0] {
		return errors.Join(ErrPortableExport, err)
	}
	if _, err := r.inspectRootLineage(ctx, g.Machine, store, *root); err != nil {
		return err
	}
	if err := r.validateRootStorageLayout(ctx, g.Machine, *root); err != nil {
		return err
	}
	if err := r.reviewSelectedStorage(ctx, *root, &g.Layout); err != nil {
		return err
	}
	return r.verifyDiskGeneration(ctx, store, g)
}
