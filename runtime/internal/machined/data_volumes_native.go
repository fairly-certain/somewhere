package machined

import (
	"context"
	"errors"
	"fmt"
)

func dataVolumeName(pool zfsPoolName, v DataVolume) (string, error) {
	if validateDataVolume(v) != nil {
		return "", ErrDataVolume
	}
	return machineVolumeName(pool, v.ID, v.MachineID)
}

func (n nativeDisks) observeDataVolume(ctx context.Context, store StoragePool, v DataVolume) (diskVolume, error) {
	name, err := dataVolumeName(n.storage.pool, v)
	if err != nil || v.StoreID != store.ID {
		return diskVolume{}, errors.Join(ErrDataVolume, err)
	}
	expectedOrigin := "-"
	if v.CloneSource != (VolumeCloneOrigin{}) {
		if _, err := n.inspectCloneOrigin(ctx, store, v.CloneSource); err != nil {
			return diskVolume{}, err
		}
		expectedOrigin, err = v.CloneSource.snapshotName(n.storage.pool)
		if err != nil {
			return diskVolume{}, err
		}
		if err := n.inspectCloneMarkers(ctx, name, v.CloneSource); err != nil {
			return diskVolume{}, err
		}
	}
	observed, err := n.volume(ctx, name, store, v.ID, "data", "none", v.MachineID)
	if err != nil || observed.Bytes != v.CapacityBytes || observed.Readonly || observed.OriginGUID != expectedOrigin || v.GUID != "" && observed.GUID != v.GUID {
		return diskVolume{}, errors.Join(ErrDataVolume, err)
	}
	observed.OriginGUID = v.CloneSource.originGUID()
	return observed, nil
}

func (n nativeDisks) PrepareDataVolume(ctx context.Context, store StoragePool, v DataVolume) (diskVolume, error) {
	if v.Stage != "planned" || validateDataVolume(v) != nil {
		return diskVolume{}, ErrDataVolume
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return diskVolume{}, err
	}
	name, err := dataVolumeName(n.storage.pool, v)
	if err != nil || v.StoreID != store.ID {
		return diskVolume{}, errors.Join(ErrDataVolume, err)
	}
	if v.CloneSource != (VolumeCloneOrigin{}) {
		if _, err := n.inspectCloneOrigin(ctx, store, v.CloneSource); err != nil {
			return diskVolume{}, err
		}
	}
	exists, err := n.storage.datasetExists(ctx, name)
	if err != nil {
		return diskVolume{}, err
	}
	if !exists {
		required := v.CapacityBytes
		if v.CloneSource != (VolumeCloneOrigin{}) {
			required = 0
		}
		if err := n.room(ctx, required); err != nil {
			return diskVolume{}, err
		}
		// Inherit the checked writable parent. Never combine readonly and
		// volmode setters on the affected ZFS kernels.
		args := []string{"create", "-s", "-b", "16384", "-V", fmt.Sprint(v.CapacityBytes)}
		if v.CloneSource != (VolumeCloneOrigin{}) {
			args = []string{"clone"}
		}
		args = append(args, "-o", storageOwnerProperty+"="+store.ID, "-o", storageRoleProperty+"=data", "-o", diskResourceProperty+"="+v.ID, "-o", diskImageProperty+"=none", "-o", diskMachineProperty+"="+v.MachineID, "-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden")
		if v.CloneSource != (VolumeCloneOrigin{}) {
			source, err := v.CloneSource.snapshotName(n.storage.pool)
			if err != nil {
				return diskVolume{}, err
			}
			args = append(args, "-o", "refreservation=none", "-o", cloneGenerationProperty+"="+v.CloneSource.GenerationID, "-o", cloneSnapshotProperty+"="+v.CloneSource.SnapshotID, source)
		}
		args = append(args, name)
		if _, err := n.storage.command(ctx, "zfs", args...); err != nil {
			return diskVolume{}, err
		}
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return diskVolume{}, err
	}
	return n.observeDataVolume(ctx, store, v)
}

func (n nativeDisks) InspectDataVolume(ctx context.Context, store StoragePool, v DataVolume) (diskVolume, error) {
	if v.Stage != "ready" {
		return diskVolume{}, ErrDataVolume
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return diskVolume{}, err
	}
	return n.observeDataVolume(ctx, store, v)
}
