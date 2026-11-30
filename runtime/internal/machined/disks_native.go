package machined

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

const diskResourceProperty = "dev.fairlycertain.somewhere:resource"
const diskImageProperty = "dev.fairlycertain.somewhere:image"
const diskMachineProperty = "dev.fairlycertain.somewhere:machine"

type nativeDisks struct{ storage nativeStorage }

func templateVolumeName(pool zfsPoolName, template ImageTemplate) (string, error) {
	if !importIDPattern.MatchString(template.ID) {
		return "", errors.New("invalid image template identity")
	}
	return pool.name() + "/images/" + template.ID, nil
}
func rootVolumeName(pool zfsPoolName, root RootDisk) (string, error) {
	return machineVolumeName(pool, root.ID, root.MachineID)
}

func machineVolumeName(pool zfsPoolName, id, machine string) (string, error) {
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(machine) {
		return "", errors.New("invalid machine volume identity")
	}
	return pool.name() + "/machines/" + id, nil
}

func (n nativeDisks) parent(ctx context.Context, store StoragePool, role string) error {
	if _, err := n.storage.Observe(ctx, store); err != nil {
		return err
	}
	properties, err := n.storage.properties(ctx, n.storage.pool.name()+"/"+role, "guid", storageOwnerProperty, storageRoleProperty, "type", "readonly")
	if err != nil {
		return err
	}
	// The child inherits this property during creation. Checking only the pool
	// could still create a readonly minor beneath a changed destination parent.
	if properties["guid"].value != store.Datasets[role] || properties[storageOwnerProperty] != (zfsProperty{store.ID, "local"}) || properties[storageRoleProperty] != (zfsProperty{role, "local"}) || properties["type"].value != "filesystem" || properties["readonly"].value != "off" {
		return errors.New("volume parent identity changed")
	}
	return nil
}

func (n nativeDisks) room(ctx context.Context, bytes int64) error {
	properties, err := n.storage.properties(ctx, n.storage.pool.name(), "available")
	if err != nil {
		return err
	}
	available, err := zfsNumber(properties["available"].value)
	if err != nil {
		return err
	}
	if bytes < 0 || available < uint64(bytes)+(1<<30) {
		return fmt.Errorf("%w: volume preparation requires its new data plus 1 GiB pool headroom: pool %s has %s free, the new data is %s", ErrStorageUnavailable, n.storage.pool.name(), gib(available), gib(uint64(max(bytes, 0))))
	}
	host, err := storageAvailable(n.storage.directory)
	if err != nil {
		return err
	}
	if host < uint64(bytes)+(64<<30) {
		return fmt.Errorf("%w: volume preparation requires its new data plus 64 GiB host headroom: the filesystem holding %s has %s free, the new data is %s", ErrStorageUnavailable, n.storage.directory, gib(host), gib(uint64(bytes)))
	}
	return nil
}

func (n nativeDisks) volume(ctx context.Context, name string, store StoragePool, resource, role, image, machine string) (diskVolume, error) {
	properties, err := n.storage.properties(ctx, name, "type", "guid", "volsize", "readonly", "origin", "sync", "volmode", "snapdev", "refreservation", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskImageProperty, diskMachineProperty)
	if err != nil {
		return diskVolume{}, err
	}
	for key, want := range map[string]string{storageOwnerProperty: store.ID, storageRoleProperty: role, diskResourceProperty: resource, diskImageProperty: image} {
		if properties[key] != (zfsProperty{want, "local"}) {
			return diskVolume{}, errors.New("volume ownership or image identity differs")
		}
	}
	if machine != "" && properties[diskMachineProperty] != (zfsProperty{machine, "local"}) {
		return diskVolume{}, errors.New("volume machine identity differs")
	}
	if properties["type"].value != "volume" || properties["sync"].value != "standard" || properties["volmode"].value != "dev" || properties["snapdev"].value != "hidden" || properties["refreservation"].value != "0" {
		return diskVolume{}, errors.New("volume has unsafe type or durability properties")
	}
	size, err := zfsNumber(properties["volsize"].value)
	if err != nil || size == 0 || size > 65536<<30 {
		return diskVolume{}, errors.New("invalid volume size")
	}
	guid := properties["guid"].value
	if !validDiskGUID(guid) {
		return diskVolume{}, errors.New("invalid volume GUID")
	}
	readonly := properties["readonly"].value
	if readonly != "on" && readonly != "off" {
		return diskVolume{}, errors.New("invalid readonly property")
	}
	return diskVolume{GUID: guid, Bytes: int64(size), Readonly: readonly == "on", OriginGUID: properties["origin"].value}, nil
}

func (n nativeDisks) snapshot(ctx context.Context, store StoragePool, template ImageTemplate) (string, error) {
	name, err := templateVolumeName(n.storage.pool, template)
	if err != nil {
		return "", err
	}
	properties, err := n.storage.properties(ctx, name+"@bootstrap", "type", "guid", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskImageProperty)
	if err != nil {
		return "", err
	}
	if properties["type"].value != "snapshot" || properties[storageOwnerProperty] != (zfsProperty{store.ID, "local"}) || properties[storageRoleProperty] != (zfsProperty{"image-snapshot", "local"}) || properties[diskResourceProperty] != (zfsProperty{template.ID, "local"}) || properties[diskImageProperty] != (zfsProperty{template.ImageSHA256, "local"}) || !validDiskGUID(properties["guid"].value) {
		return "", errors.New("snapshot identity or owner differs")
	}
	return properties["guid"].value, nil
}
func (n nativeDisks) snapshotExists(ctx context.Context, name string) (bool, error) {
	output, err := n.storage.command(ctx, "zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-r", n.storage.pool.name())
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		if line == name {
			return true, nil
		}
	}
	return false, nil
}

func (n nativeDisks) CreateTemplate(ctx context.Context, store StoragePool, template ImageTemplate) (diskVolume, error) {
	if template.Stage != "planned" {
		return diskVolume{}, errors.New("template creation requires its planned intent")
	}
	if err := n.parent(ctx, store, "images"); err != nil {
		return diskVolume{}, err
	}
	name, err := templateVolumeName(n.storage.pool, template)
	if err != nil {
		return diskVolume{}, err
	}
	exists, err := n.storage.datasetExists(ctx, name)
	if err != nil {
		return diskVolume{}, err
	}
	if !exists {
		if err := n.room(ctx, template.CapacityBytes); err != nil {
			return diskVolume{}, err
		}
		// The checked pool supplies readonly=off. Do not combine an explicit
		// readonly update with volmode: OpenZFS minor replacement can race it
		// and panic the host (openzfs/zfs#19269). Read back writability below.
		_, err = n.storage.command(ctx, "zfs", "create", "-s", "-b", "16384", "-V", fmt.Sprint(template.CapacityBytes),
			"-o", storageOwnerProperty+"="+store.ID, "-o", storageRoleProperty+"=image", "-o", diskResourceProperty+"="+template.ID, "-o", diskImageProperty+"="+template.ImageSHA256,
			"-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden", name)
		if err != nil {
			return diskVolume{}, err
		}
	}
	observation, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err == nil && (observation.OriginGUID != "-" || observation.Bytes != template.CapacityBytes || observation.Readonly) {
		return diskVolume{}, errors.New("new template is not an empty independent writable volume")
	}
	return observation, err
}

func (n nativeDisks) PopulateTemplate(ctx context.Context, store StoragePool, template ImageTemplate, source diskSource) error {
	if template.Stage != "created" {
		return errors.New("template population requires recorded creation")
	}
	if err := n.parent(ctx, store, "images"); err != nil {
		return err
	}
	name, err := templateVolumeName(n.storage.pool, template)
	if err != nil {
		return err
	}
	observation, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err != nil {
		return err
	}
	if observation.GUID != template.GUID || observation.Bytes != template.CapacityBytes || observation.Readonly || observation.OriginGUID != "-" {
		return errors.New("template cannot be populated safely")
	}
	exists, err := n.snapshotExists(ctx, name+"@bootstrap")
	if err != nil {
		return err
	}
	if exists {
		return errors.New("refusing to overwrite a snapshotted template")
	}
	if err := n.room(ctx, template.CapacityBytes); err != nil {
		return err
	}
	root, err := os.OpenRoot(source.Directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	input, err := root.Open("rootfs.ext4")
	if err != nil {
		return err
	}
	defer func() { _ = input.Close() }()
	info, err := input.Stat()
	if err != nil {
		return err
	}
	lexical, err := root.Lstat("rootfs.ext4")
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !lexical.Mode().IsRegular() || !os.SameFile(info, lexical) || info.Size() != source.File.Bytes || source.File != template.Source {
		return errors.New("template source is not the retained image file")
	}
	device, err := n.openVolume(ctx, name, template.CapacityBytes, volumeWriteShared)
	if err != nil {
		return err
	}
	defer func() { _ = device.Close() }()
	// Recheck the GUID after opening the block device. The descriptor remains
	// open across copying and readback, preventing minor-number reuse.
	opened, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err != nil {
		return err
	}
	if opened.GUID != template.GUID {
		return errors.New("opened template identity changed")
	}
	return copyImageVolume(ctx, input, device, source.File, template.CapacityBytes)
}

func (n nativeDisks) SealTemplate(ctx context.Context, store StoragePool, template ImageTemplate) (diskVolume, error) {
	if template.Stage != "copied" {
		return diskVolume{}, errors.New("template sealing requires its checked copy")
	}
	if err := n.parent(ctx, store, "images"); err != nil {
		return diskVolume{}, err
	}
	name, err := templateVolumeName(n.storage.pool, template)
	if err != nil {
		return diskVolume{}, err
	}
	observation, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err != nil {
		return diskVolume{}, err
	}
	if observation.GUID != template.GUID || observation.Bytes != template.CapacityBytes || observation.OriginGUID != "-" {
		return diskVolume{}, errors.New("template identity changed before sealing")
	}
	if !observation.Readonly {
		if _, err := n.storage.command(ctx, "zfs", "set", "readonly=on", name); err != nil {
			return diskVolume{}, err
		}
	}
	exists, err := n.snapshotExists(ctx, name+"@bootstrap")
	if err != nil {
		return diskVolume{}, err
	}
	if !exists {
		if _, err := n.storage.command(ctx, "zfs", "snapshot", "-o", storageOwnerProperty+"="+store.ID, "-o", storageRoleProperty+"=image-snapshot", "-o", diskResourceProperty+"="+template.ID, "-o", diskImageProperty+"="+template.ImageSHA256, name+"@bootstrap"); err != nil {
			return diskVolume{}, err
		}
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return diskVolume{}, err
	}
	// The pending snapshot GUID is admitted only after observing its complete
	// identity and read-only source. A ready record never recreates a snapshot.
	observed, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err != nil {
		return diskVolume{}, err
	}
	observed.SnapshotGUID, err = n.snapshot(ctx, store, template)
	return observed, err
}

func (n nativeDisks) InspectTemplate(ctx context.Context, store StoragePool, template ImageTemplate) (diskVolume, error) {
	if err := n.parent(ctx, store, "images"); err != nil {
		return diskVolume{}, err
	}
	name, err := templateVolumeName(n.storage.pool, template)
	if err != nil {
		return diskVolume{}, err
	}
	observation, err := n.volume(ctx, name, store, template.ID, "image", template.ImageSHA256, "")
	if err != nil {
		return diskVolume{}, err
	}
	observation.SnapshotGUID, err = n.snapshot(ctx, store, template)
	if err != nil {
		return diskVolume{}, err
	}
	if observation.GUID != template.GUID || observation.Bytes != template.CapacityBytes || observation.SnapshotGUID != template.SnapshotGUID || !observation.Readonly || observation.OriginGUID != "-" {
		return diskVolume{}, errors.New("immutable template identity changed")
	}
	return observation, nil
}

func (n nativeDisks) CloneRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (diskVolume, error) {
	if root.Stage != "planned" || root.StoreID != store.ID || root.TemplateID != template.ID || root.GenerationID != template.GenerationID || root.OriginGUID != template.snapshotGUID() || root.CloneSource != template.CloneSource {
		return diskVolume{}, errors.New("root clone requires matching planned intent")
	}
	if _, err := n.inspectOrigin(ctx, store, template); err != nil {
		return diskVolume{}, err
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return diskVolume{}, err
	}
	name, err := rootVolumeName(n.storage.pool, root)
	if err != nil {
		return diskVolume{}, err
	}
	source, err := template.snapshotName(n.storage.pool)
	if err != nil {
		return diskVolume{}, err
	}
	exists, err := n.storage.datasetExists(ctx, name)
	if err != nil {
		return diskVolume{}, err
	}
	if !exists {
		if err := n.room(ctx, 0); err != nil {
			return diskVolume{}, err
		}
		// Clone properties inherit from the destination parent, not the sealed
		// source. Avoid readonly with volmode here for the same creation race.
		args := []string{"clone", "-o", storageOwnerProperty + "=" + store.ID, "-o", storageRoleProperty + "=root", "-o", diskResourceProperty + "=" + root.ID, "-o", diskImageProperty + "=" + template.ImageSHA256, "-o", diskMachineProperty + "=" + root.MachineID,
			"-o", "refreservation=none", "-o", "sync=standard", "-o", "volmode=dev", "-o", "snapdev=hidden"}
		if template.GenerationID != "" {
			args = append(args, "-o", diskGenerationProperty+"="+template.GenerationID)
		}
		if template.CloneSource != (VolumeCloneOrigin{}) {
			args = append(args, "-o", cloneGenerationProperty+"="+template.CloneSource.GenerationID, "-o", cloneSnapshotProperty+"="+template.CloneSource.SnapshotID)
		}
		args = append(args, source, name)
		_, err = n.storage.command(ctx, "zfs", args...)
		if err != nil {
			return diskVolume{}, err
		}
	}
	return n.observeRoot(ctx, store, template, root)
}
func (n nativeDisks) observeRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (diskVolume, error) {
	name, err := rootVolumeName(n.storage.pool, root)
	if err != nil {
		return diskVolume{}, err
	}
	source, err := template.snapshotName(n.storage.pool)
	if err != nil {
		return diskVolume{}, err
	}
	observation, err := n.volume(ctx, name, store, root.ID, "root", template.ImageSHA256, root.MachineID)
	if err != nil {
		return diskVolume{}, err
	}
	if observation.Readonly || root.GenerationID != template.GenerationID || root.TemplateID != template.ID || root.CloneSource != template.CloneSource {
		return diskVolume{}, errors.New("root volume is not writable")
	}
	if template.GenerationID != "" {
		props, err := n.storage.properties(ctx, name, diskGenerationProperty)
		if err != nil {
			return diskVolume{}, err
		}
		if props[diskGenerationProperty] != (zfsProperty{template.GenerationID, "local"}) {
			return diskVolume{}, ErrBaseGeneration
		}
	}
	if err := n.inspectCloneMarkers(ctx, name, template.CloneSource); err != nil {
		return diskVolume{}, err
	}
	if observation.OriginGUID != source {
		return diskVolume{}, errors.New("root volume has another clone origin")
	}
	observation.OriginGUID, err = n.originSnapshot(ctx, store, template)
	if err == nil && observation.OriginGUID != root.OriginGUID {
		return diskVolume{}, errors.New("root snapshot origin identity changed")
	}
	return observation, err
}
func (n nativeDisks) GrowRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (diskVolume, error) {
	if root.Stage != "cloned" {
		return diskVolume{}, errors.New("only an unbooted recorded clone may be extended")
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return diskVolume{}, err
	}
	observation, err := n.observeRoot(ctx, store, template, root)
	if err != nil {
		return diskVolume{}, err
	}
	if observation.GUID != root.GUID || observation.Readonly || observation.Bytes < template.capacityBytes() || observation.Bytes > root.CapacityBytes {
		return diskVolume{}, errors.New("refusing a different, read-only or oversized clone")
	}
	if observation.Bytes < root.CapacityBytes {
		name, err := rootVolumeName(n.storage.pool, root)
		if err != nil {
			return diskVolume{}, err
		}
		if _, err := n.storage.command(ctx, "zfs", "set", fmt.Sprintf("volsize=%d", root.CapacityBytes), name); err != nil {
			return diskVolume{}, err
		}
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return diskVolume{}, err
	}
	return n.observeRoot(ctx, store, template, root)
}
func (n nativeDisks) InspectRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (diskVolume, error) {
	if err := n.parent(ctx, store, "machines"); err != nil {
		return diskVolume{}, err
	}
	observation, err := n.observeRoot(ctx, store, template, root)
	if err != nil {
		return diskVolume{}, err
	}
	return observation, checkRootObservation(root, observation)
}

// gib prints a byte count in GiB with one decimal, for refusals a person reads.
func gib(bytes uint64) string {
	return fmt.Sprintf("%.1f GiB", float64(bytes)/float64(1<<30))
}
