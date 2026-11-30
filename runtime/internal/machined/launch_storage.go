package machined

import (
	"context"
	"errors"
	"reflect"
)

// Paths and device permissions share the same ordered selection. No peer may
// supply a host path, drive identifier or jailed path independently of it.
type launchStorageNode struct {
	volume PersistentVolume
	path   string
}

type launchStorageMapping struct {
	nodes       []launchStorageNode
	drives      []map[string]any
	permissions []string
}

func mapLaunchStorage(pool zfsPoolName, root RootDisk, layout *StorageLayout) (launchStorageMapping, error) {
	if !pool.valid() {
		return launchStorageMapping{}, ErrStorageLayout
	}
	storage := rootStorage(root)
	if layout != nil {
		if validateStorageLayout(*layout) != nil || layout.MachineID != root.MachineID || layout.Storage.Volumes[0] != storage.Volumes[0] {
			return launchStorageMapping{}, ErrStorageLayout
		}
		storage = layout.Storage
	}
	mapping := launchStorageMapping{}
	for i, volume := range storage.Volumes {
		name, err := machineVolumeName(pool, volume.ID, storage.MachineID)
		if err != nil {
			return launchStorageMapping{}, err
		}
		id, path := "root", "/root.disk"
		if i > 0 {
			id = "data-" + volume.ID
			path = "/" + id + ".disk"
		}
		mapping.drives = append(mapping.drives, map[string]any{"drive_id": id, "path_on_host": path, "is_root_device": i == 0, "is_read_only": false, "cache_type": "Writeback"})
		mapping.nodes = append(mapping.nodes, launchStorageNode{volume: volume, path: path[1:]})
		mapping.permissions = append(mapping.permissions, "DeviceAllow=/dev/zvol/"+name+" rw")
	}
	return mapping, nil
}

// Inspect the current complete selection under storageMu. Publication receipts
// are historical: an allocation staged afterwards must not disappear from this
// review just because the previous head is still well formed.
func (r *Registry) reviewSelectedStorage(ctx context.Context, root RootDisk, layout *StorageLayout) error {
	if layout == nil {
		if err := r.stagedDataVolumes(ctx, root.MachineID); err != nil {
			return err
		}
		store, err := r.storageRecord(ctx)
		if err != nil || store == nil || store.Stage != "ready" || store.ID != root.StoreID {
			return errors.Join(ErrStorageLayout, err)
		}
		return r.inspectStorageLayout(ctx, *store, rootStorage(root))
	}
	current, volumes, err := r.selectedStorageVolumes(ctx, root, layout)
	if err != nil {
		return err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != root.StoreID {
		return errors.Join(ErrStorageLayout, err)
	}
	return r.inspectSelectedStorage(ctx, *store, current, volumes)
}

func (r *Registry) inspectSelectedStorage(ctx context.Context, store StoragePool, storage PersistentStorage, volumes []DataVolume) error {
	for _, v := range volumes {
		actual, err := r.diskHost.InspectDataVolume(ctx, store, v)
		if err != nil || actual.GUID != v.GUID || actual.Bytes != v.CapacityBytes || actual.Readonly || actual.OriginGUID != v.CloneSource.originGUID() {
			return errors.Join(ErrStorageLayout, err)
		}
	}
	if err := r.inspectStorageLayout(ctx, store, storage); err != nil {
		return errors.Join(ErrStorageLayout, err)
	}
	return nil
}

func (r *Registry) selectedStorageVolumes(ctx context.Context, root RootDisk, layout *StorageLayout) (PersistentStorage, []DataVolume, error) {
	if layout == nil {
		return PersistentStorage{}, nil, ErrStorageLayout
	}
	if _, err := mapLaunchStorage("", root, layout); err != nil {
		return PersistentStorage{}, nil, err
	}
	q := StorageLayoutRequest{}
	for _, volume := range layout.Storage.Volumes[1:] {
		q.DataVolumeIDs = append(q.DataVolumeIDs, volume.ID)
	}
	current, volumes, err := r.selectStorageLayout(ctx, root.MachineID, root, q)
	if err != nil || !reflect.DeepEqual(current, layout.Storage) {
		return PersistentStorage{}, nil, errors.Join(ErrStorageLayout, err)
	}
	return current, volumes, nil
}
