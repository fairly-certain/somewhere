package machined

import "context"

const diskGenerationProperty = "dev.fairlycertain.somewhere:generation"

func (n nativeDisks) originSnapshot(ctx context.Context, store StoragePool, origin diskOrigin) (string, error) {
	if _, err := origin.snapshotName(n.storage.pool); err != nil {
		return "", err
	}
	if origin.CloneSource != (VolumeCloneOrigin{}) {
		return n.inspectCloneOrigin(ctx, store, origin.CloneSource)
	}
	if origin.GenerationID == "" {
		return n.snapshot(ctx, store, origin.ImageTemplate)
	}
	return n.InspectCheckpoint(ctx, store, *origin.Checkpoint)
}

func (n nativeDisks) inspectOrigin(ctx context.Context, store StoragePool, origin diskOrigin) (diskVolume, error) {
	if _, err := origin.snapshotName(n.storage.pool); err != nil {
		return diskVolume{}, err
	}
	observed, err := n.InspectTemplate(ctx, store, origin.ImageTemplate)
	if err != nil {
		return observed, err
	}
	if origin.GenerationID == "" && origin.CloneSource == (VolumeCloneOrigin{}) {
		return observed, nil
	}
	guid, err := n.originSnapshot(ctx, store, origin)
	if err != nil || guid != origin.snapshotGUID() {
		return observed, ErrStorageConflict
	}
	return observed, nil
}
