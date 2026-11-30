package machined

import (
	"context"
	"errors"
)

// bootstrapTemplate resolves desired image input without preparing storage.
// Definitions can precede the physical template. A retained template, however,
// must still describe the checked artifact rather than merely share its digest.
func (r *Registry) bootstrapTemplate(ctx context.Context, machine Machine, store StoragePool) (diskSource, *ImageTemplate, error) {
	source, err := r.diskImageSource(ctx, machine)
	if err != nil {
		return diskSource{}, nil, err
	}
	template, err := r.imageTemplate(ctx, store.ID, machine.Spec.ImageSHA256)
	if err != nil {
		return diskSource{}, nil, err
	}
	if template != nil && template.Source != source.File {
		return diskSource{}, nil, errors.New("retained image differs from its template source")
	}
	return source, template, nil
}

func checkRootOrigin(machine Machine, store StoragePool, template *ImageTemplate, root RootDisk) error {
	if template == nil || template.Stage != "ready" || template.StoreID != store.ID || template.ImageSHA256 != machine.Spec.ImageSHA256 || root.MachineID != machine.ID || root.StoreID != store.ID || root.CapacityBytes != int64(machine.Spec.DiskGiB)<<30 || root.CapacityBytes < template.CapacityBytes || root.TemplateID != template.ID || root.OriginGUID != template.SnapshotGUID {
		return errors.New("root disk differs from its machine, pool or immutable origin")
	}
	return nil
}

// diskOrigin retains bootstrap ancestry and the immediate immutable source.
// A generation is never represented as an ImageTemplate.
type diskOrigin struct {
	CloneSource VolumeCloneOrigin
	ImageTemplate
	GenerationID string
	Checkpoint   *RootCheckpoint
}

func (o diskOrigin) snapshotGUID() string {
	if o.CloneSource != (VolumeCloneOrigin{}) {
		return o.CloneSource.SnapshotGUID
	}
	if o.GenerationID == "" {
		return o.SnapshotGUID
	}
	if o.Checkpoint == nil {
		return ""
	}
	return o.Checkpoint.SnapshotGUID
}
func (o diskOrigin) capacityBytes() int64 {
	if o.CloneSource != (VolumeCloneOrigin{}) {
		return o.CloneSource.Bytes
	}
	if o.GenerationID == "" {
		return o.CapacityBytes
	}
	if o.Checkpoint == nil {
		return 0
	}
	return o.Checkpoint.Root.CapacityBytes
}
func (o diskOrigin) snapshotName(pool zfsPoolName) (string, error) {
	if o.CloneSource != (VolumeCloneOrigin{}) {
		if o.GenerationID != "" && !importIDPattern.MatchString(o.GenerationID) || o.Checkpoint != nil || o.CloneSource.Position != 0 {
			return "", ErrGenerationClone
		}
		return o.CloneSource.snapshotName(pool)
	}
	if o.GenerationID != "" {
		if !importIDPattern.MatchString(o.GenerationID) || o.Checkpoint == nil || o.Checkpoint.Stage != "ready" || o.Checkpoint.Root.TemplateID != o.ID || o.Checkpoint.Machine.Spec.ImageSHA256 != o.ImageSHA256 {
			return "", ErrBaseGeneration
		}
		return checkpointName(pool, *o.Checkpoint)
	}
	if o.Checkpoint != nil {
		return "", ErrBaseGeneration
	}
	name, err := templateVolumeName(pool, o.ImageTemplate)
	return name + "@bootstrap", err
}

func checkResolvedRoot(machine Machine, store StoragePool, origin diskOrigin, root RootDisk) error {
	if origin.Stage != "ready" || origin.StoreID != store.ID || root.StoreID != store.ID || root.MachineID != machine.ID || root.TemplateID != origin.ID || root.GenerationID != machine.Spec.GenerationID || root.GenerationID != origin.GenerationID || root.CloneSource != origin.CloneSource || root.OriginGUID != origin.snapshotGUID() || root.CapacityBytes != int64(machine.Spec.DiskGiB)<<30 || root.CapacityBytes < origin.capacityBytes() {
		return ErrStorageConflict
	}
	return nil
}

// resolveDesiredOrigin checks a retained source without creating any resource.
func (r *Registry) resolveDesiredOrigin(ctx context.Context, machine Machine, store StoragePool) (diskOrigin, error) {
	if store.Stage != "ready" {
		return diskOrigin{}, ErrStorageUnavailable
	}
	_, template, err := r.bootstrapTemplate(ctx, machine, store)
	if err != nil {
		return diskOrigin{}, err
	}
	if template == nil || template.Stage != "ready" {
		return diskOrigin{}, ErrStorageUnavailable
	}
	origin := diskOrigin{ImageTemplate: *template}
	if machine.Spec.Purpose == GenerationClonePurpose {
		cloned, err := r.cloneForMachine(ctx, machine.ID)
		if err != nil || cloned == nil || cloned.Machine != machine || cloned.Source.Layout.Storage.Volumes[0].StoreID != store.ID {
			return origin, errors.Join(ErrGenerationClone, err)
		}
		origin.CloneSource = cloneVolumeOrigin(cloned.Source, 0)
	}
	observed, err := r.diskHost.InspectTemplate(ctx, store, *template)
	if err != nil {
		return origin, err
	}
	if err := checkTemplateObservation(*template, observed); err != nil {
		return origin, err
	}
	if machine.Spec.GenerationID != "" {
		generation, err := r.baseGeneration(ctx, machine.Spec.GenerationID)
		if err != nil {
			return origin, err
		}
		if generation.DiskGenerationID != "" {
			cloned, err := r.cloneForMachine(ctx, machine.ID)
			if err != nil || cloned == nil || cloned.CandidateID != generation.ID || cloned.Machine != machine || cloned.Source.ID != generation.DiskGenerationID || cloned.Source.Layout.Storage.Volumes[0].StoreID != store.ID {
				return origin, errors.Join(ErrBaseGeneration, err)
			}
			origin.GenerationID = generation.ID
			origin.CloneSource = cloneVolumeOrigin(cloned.Source, 0)
			return origin, nil
		}
		cp, err := r.generationCheckpoint(ctx, generation)
		if err != nil {
			return origin, err
		}
		if machine.Spec.Purpose != BaseVerificationPurpose || cp.Root.StoreID != store.ID || cp.Root.TemplateID != template.ID || cp.Machine.Spec.ImageSHA256 != machine.Spec.ImageSHA256 || cp.Machine.Spec.KernelSHA256 != machine.Spec.KernelSHA256 || cp.Machine.Spec.VMMSHA256 != machine.Spec.VMMSHA256 {
			return origin, ErrBaseGeneration
		}
		origin.GenerationID, origin.Checkpoint = generation.ID, &cp
	}
	return origin, nil
}

func (r *Registry) resolveRootOrigin(ctx context.Context, machine Machine, store StoragePool, root RootDisk) (diskOrigin, error) {
	origin, err := r.resolveDesiredOrigin(ctx, machine, store)
	if err != nil {
		return origin, err
	}
	return origin, checkResolvedRoot(machine, store, origin, root)
}

func (r *Registry) inspectRootLineage(ctx context.Context, machine Machine, store StoragePool, root RootDisk) (diskOrigin, error) {
	origin, err := r.resolveRootOrigin(ctx, machine, store, root)
	if err != nil {
		return origin, err
	}
	observed, err := r.diskHost.InspectRoot(ctx, store, origin, root)
	if err != nil {
		return origin, err
	}
	return origin, checkRootObservation(root, observed)
}
