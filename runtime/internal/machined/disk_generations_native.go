package machined

import (
	"context"
	"errors"
	"strconv"
	"strings"
)

const checkpointVolumeProperty = "dev.fairlycertain.somewhere:source-volume"
const checkpointGenerationProperty = "dev.fairlycertain.somewhere:disk-generation"
const checkpointLayoutProperty = "dev.fairlycertain.somewhere:storage-layout"

func storageSnapshotName(pool zfsPoolName, p DiskGeneration, index int) (string, error) {
	if validateDiskGeneration(p) != nil || index < 0 || index >= len(p.Snapshots) {
		return "", ErrDiskGeneration
	}
	source, err := machineVolumeName(pool, p.Layout.Storage.Volumes[index].ID, p.Machine.ID)
	if err != nil {
		return "", err
	}
	return source + "@forge-" + p.Snapshots[index].ID, nil
}
func storageSnapshotMarkers(store StoragePool, p DiskGeneration, index int) map[string]string {
	return map[string]string{storageOwnerProperty: store.ID, storageRoleProperty: "volume-checkpoint", diskResourceProperty: p.Snapshots[index].ID, diskMachineProperty: p.Machine.ID, checkpointVolumeProperty: p.Layout.Storage.Volumes[index].GUID, checkpointGenerationProperty: p.ID, checkpointLayoutProperty: p.Layout.ID}
}
func (n nativeDisks) CreateStorageSnapshot(ctx context.Context, store StoragePool, p DiskGeneration, index int) (string, error) {
	name, err := storageSnapshotName(n.storage.pool, p, index)
	if err != nil || p.Stage != "planned" || p.Snapshots[index].GUID != "" || p.Layout.Storage.Volumes[index].StoreID != store.ID {
		return "", errors.Join(ErrDiskGeneration, err)
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return "", err
	}
	v := p.Layout.Storage.Volumes[index]
	source, err := machineVolumeName(n.storage.pool, v.ID, p.Machine.ID)
	if err != nil {
		return "", err
	}
	properties, err := n.storage.properties(ctx, source, "type", "guid", "volsize", "readonly", "volmode", "sync", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, diskImageProperty)
	if err != nil {
		return "", err
	}
	image := p.Machine.Spec.ImageSHA256
	if v.Role == "data" {
		image = "none"
	}
	for key, want := range map[string]string{storageOwnerProperty: store.ID, storageRoleProperty: v.Role, diskResourceProperty: v.ID, diskMachineProperty: p.Machine.ID, diskImageProperty: image} {
		if properties[key] != (zfsProperty{want, "local"}) {
			return "", ErrDiskGeneration
		}
	}
	if properties["type"].value != "volume" || properties["guid"].value != v.GUID || properties["volsize"].value != strconv.FormatInt(v.Bytes, 10) || properties["readonly"].value != "off" || properties["volmode"].value != "dev" || properties["sync"].value != "standard" {
		return "", ErrDiskGeneration
	}
	exists, err := n.snapshotExists(ctx, name)
	if err != nil {
		return "", err
	}
	if !exists {
		if err := n.room(ctx, 0); err != nil {
			return "", err
		}
		markers := storageSnapshotMarkers(store, p, index)
		// Fixed ordering makes the native command inspectable; all values are
		// checked resource identities. No recursive or forced snapshot operation.
		args := []string{"snapshot"}
		for _, key := range []string{storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, checkpointVolumeProperty, checkpointGenerationProperty, checkpointLayoutProperty} {
			args = append(args, "-o", key+"="+markers[key])
		}
		args = append(args, name)
		if _, err := n.storage.command(ctx, "zfs", args...); err != nil {
			return "", err
		}
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return "", err
	}
	return n.InspectStorageSnapshot(ctx, store, p, index)
}

// StorageGUIDs lists the GUID of every volume and snapshot in the owned pool.
// A GUID survives renames, so presence by GUID is the liveness evidence.
func (n nativeDisks) StorageGUIDs(ctx context.Context, store StoragePool) (map[string]bool, error) {
	if err := n.parent(ctx, store, "machines"); err != nil {
		return nil, err
	}
	output, err := n.storage.command(ctx, "zfs", "list", "-H", "-p", "-r", "-t", "volume,snapshot", "-o", "guid", n.storage.pool.name())
	if err != nil {
		return nil, err
	}
	present := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(output), "\n") {
		if line == "" {
			continue
		}
		if !validDiskGUID(line) {
			return nil, ErrPersistentStorage
		}
		present[line] = true
	}
	return present, nil
}

func (n nativeDisks) InspectStorageSnapshot(ctx context.Context, store StoragePool, p DiskGeneration, index int) (string, error) {
	name, err := storageSnapshotName(n.storage.pool, p, index)
	if err != nil || p.Layout.Storage.Volumes[index].StoreID != store.ID {
		return "", errors.Join(ErrDiskGeneration, err)
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return "", err
	}
	properties, err := n.storage.properties(ctx, name, "type", "guid", "volsize", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, checkpointVolumeProperty, checkpointGenerationProperty, checkpointLayoutProperty)
	if err != nil {
		return "", err
	}
	for key, want := range storageSnapshotMarkers(store, p, index) {
		if properties[key] != (zfsProperty{want, "local"}) {
			return "", ErrDiskGeneration
		}
	}
	guid := properties["guid"].value
	if properties["type"].value != "snapshot" || !validDiskGUID(guid) || properties["volsize"].value != strconv.FormatInt(p.Layout.Storage.Volumes[index].Bytes, 10) || p.Snapshots[index].GUID != "" && p.Snapshots[index].GUID != guid {
		return "", ErrDiskGeneration
	}
	return guid, nil
}
