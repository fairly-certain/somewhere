package machined

import (
	"context"
	"errors"
	"fmt"
)

const checkpointRootProperty = "dev.fairlycertain.somewhere:source-root"

func checkpointName(pool zfsPoolName, item RootCheckpoint) (string, error) {
	if err := validateCheckpoint(item); err != nil {
		return "", err
	}
	name, err := rootVolumeName(pool, item.Root)
	if err != nil {
		return "", err
	}
	return name + "@forge-" + item.ID, nil
}

func (n nativeDisks) CreateCheckpoint(ctx context.Context, store StoragePool, template diskOrigin, item RootCheckpoint) (string, error) {
	if item.Stage != "planned" || item.Root.StoreID != store.ID || item.Root.TemplateID != template.ID || item.Machine.Spec.ImageSHA256 != template.ImageSHA256 {
		return "", ErrStorageConflict
	}
	name, err := checkpointName(n.storage.pool, item)
	if err != nil {
		return "", err
	}
	if _, err := n.InspectRoot(ctx, store, template, item.Root); err != nil {
		return "", err
	}
	exists, err := n.snapshotExists(ctx, name)
	if err != nil {
		return "", err
	}
	if !exists {
		if err := n.room(ctx, 0); err != nil {
			return "", err
		}
		_, err = n.storage.command(ctx, "zfs", "snapshot",
			"-o", storageOwnerProperty+"="+store.ID,
			"-o", storageRoleProperty+"=root-checkpoint",
			"-o", diskResourceProperty+"="+item.ID,
			"-o", diskMachineProperty+"="+item.Machine.ID,
			"-o", diskImageProperty+"="+item.Machine.Spec.ImageSHA256,
			"-o", checkpointRootProperty+"="+item.Root.GUID, name)
		if err != nil {
			return "", err
		}
	}
	// A lost snapshot reply may have committed the operation. Retry observes
	// its exact markers; it never overwrites or recreates a ready checkpoint.
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return "", err
	}
	return n.InspectCheckpoint(ctx, store, item)
}

func (n nativeDisks) InspectCheckpoint(ctx context.Context, store StoragePool, item RootCheckpoint) (string, error) {
	if item.Root.StoreID != store.ID {
		return "", ErrStorageConflict
	}
	name, err := checkpointName(n.storage.pool, item)
	if err != nil {
		return "", err
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return "", err
	}
	properties, err := n.storage.properties(ctx, name, "type", "guid", "volsize", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, diskImageProperty, checkpointRootProperty)
	if err != nil {
		return "", err
	}
	for property, value := range map[string]string{
		storageOwnerProperty: store.ID, storageRoleProperty: "root-checkpoint", diskResourceProperty: item.ID,
		diskMachineProperty: item.Machine.ID, diskImageProperty: item.Machine.Spec.ImageSHA256, checkpointRootProperty: item.Root.GUID,
	} {
		if properties[property] != (zfsProperty{value, "local"}) {
			return "", fmt.Errorf("root checkpoint has unexpected %s", property)
		}
	}
	bytes, err := zfsNumber(properties["volsize"].value)
	guid := properties["guid"].value
	if err != nil || bytes > 65536<<30 {
		return "", errors.New("invalid root checkpoint capacity")
	}
	if int64(bytes) != item.Root.CapacityBytes || properties["type"].value != "snapshot" || !validDiskGUID(guid) || item.SnapshotGUID != "" && item.SnapshotGUID != guid {
		return "", errors.New("root checkpoint identity, type or capacity changed")
	}
	return guid, nil
}
