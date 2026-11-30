package machined

import (
	"context"
	"errors"
	"strconv"
)

// VolumeCloneOrigin is a comparable immutable source. Its zero value preserves
// the original root/template and empty-data encodings.
type VolumeCloneOrigin struct {
	GenerationID string `json:"generation_id" yaml:"generation_id"`
	LayoutID     string `json:"layout_id" yaml:"layout_id"`
	MachineID    string `json:"machine_id" yaml:"machine_id"`
	VolumeID     string `json:"volume_id" yaml:"volume_id"`
	VolumeGUID   string `json:"volume_guid" yaml:"volume_guid"`
	SnapshotID   string `json:"snapshot_id" yaml:"snapshot_id"`
	SnapshotGUID string `json:"snapshot_guid" yaml:"snapshot_guid"`
	Position     int    `json:"position" yaml:"position"`
	Bytes        int64  `json:"bytes" yaml:"bytes"`
}

func cloneVolumeOrigin(g DiskGeneration, i int) VolumeCloneOrigin {
	v, s := g.Layout.Storage.Volumes[i], g.Snapshots[i]
	return VolumeCloneOrigin{GenerationID: g.ID, LayoutID: g.Layout.ID, MachineID: g.Machine.ID, VolumeID: v.ID, VolumeGUID: v.GUID, SnapshotID: s.ID, SnapshotGUID: s.GUID, Position: i, Bytes: v.Bytes}
}
func validateCloneOrigin(o VolumeCloneOrigin) error {
	if o == (VolumeCloneOrigin{}) {
		return nil
	}
	ids := map[string]bool{}
	for _, id := range []string{o.GenerationID, o.LayoutID, o.MachineID, o.VolumeID, o.SnapshotID} {
		if !importIDPattern.MatchString(id) || ids[id] {
			return ErrGenerationClone
		}
		ids[id] = true
	}
	if !validDiskGUID(o.VolumeGUID) || !validDiskGUID(o.SnapshotGUID) || o.VolumeGUID == o.SnapshotGUID || o.Position < 0 || o.Position > maxStagedDataVolumes || o.Bytes < 16384 || o.Bytes%16384 != 0 || o.Bytes > 65536<<30 {
		return ErrGenerationClone
	}
	return nil
}
func (o VolumeCloneOrigin) snapshotName(pool zfsPoolName) (string, error) {
	if o == (VolumeCloneOrigin{}) || validateCloneOrigin(o) != nil {
		return "", ErrGenerationClone
	}
	name, err := machineVolumeName(pool, o.VolumeID, o.MachineID)
	return name + "@forge-" + o.SnapshotID, err
}
func (o VolumeCloneOrigin) originGUID() string {
	if o == (VolumeCloneOrigin{}) {
		return "-"
	}
	return o.SnapshotGUID
}

const cloneGenerationProperty = "dev.fairlycertain.somewhere:clone-generation"
const cloneSnapshotProperty = "dev.fairlycertain.somewhere:clone-snapshot"

func (n nativeDisks) inspectCloneOrigin(ctx context.Context, store StoragePool, o VolumeCloneOrigin) (string, error) {
	name, err := o.snapshotName(n.storage.pool)
	if err != nil {
		return "", err
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return "", err
	}
	props, err := n.storage.properties(ctx, name, "type", "guid", "volsize", "defer_destroy", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, checkpointVolumeProperty, checkpointGenerationProperty, checkpointLayoutProperty)
	if err != nil {
		return "", err
	}
	for key, want := range map[string]string{storageOwnerProperty: store.ID, storageRoleProperty: "volume-checkpoint", diskResourceProperty: o.SnapshotID, diskMachineProperty: o.MachineID, checkpointVolumeProperty: o.VolumeGUID, checkpointGenerationProperty: o.GenerationID, checkpointLayoutProperty: o.LayoutID} {
		if props[key] != (zfsProperty{want, "local"}) {
			return "", ErrGenerationClone
		}
	}
	if props["type"].value != "snapshot" || props["guid"].value != o.SnapshotGUID || props["volsize"].value != strconv.FormatInt(o.Bytes, 10) || props["defer_destroy"].value != "off" {
		return "", ErrGenerationClone
	}
	return o.SnapshotGUID, nil
}
func (n nativeDisks) inspectCloneMarkers(ctx context.Context, name string, o VolumeCloneOrigin) error {
	if o == (VolumeCloneOrigin{}) {
		return nil
	}
	p, err := n.storage.properties(ctx, name, cloneGenerationProperty, cloneSnapshotProperty)
	if err != nil || p[cloneGenerationProperty] != (zfsProperty{o.GenerationID, "local"}) || p[cloneSnapshotProperty] != (zfsProperty{o.SnapshotID, "local"}) {
		return errors.Join(ErrGenerationClone, err)
	}
	return nil
}
