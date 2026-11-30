package machined

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

func (n nativeDisks) ReviewGenerationRetirement(ctx context.Context, p GenerationRetirementPlan) ([]StorageCleanupObject, error) {
	if err := validateGenerationRetirementPlan(p); err != nil {
		return nil, err
	}
	if err := n.parent(ctx, p.Store, "machines"); err != nil {
		return nil, err
	}
	for _, v := range p.Generation.Layout.Storage.Volumes {
		name, err := machineVolumeName(p.Store.PoolName, v.ID, p.Generation.Machine.ID)
		if err != nil {
			return nil, err
		}
		props, err := n.storage.properties(ctx, name, "type", "guid", "volsize", "readonly", "volmode", "sync", storageOwnerProperty, storageRoleProperty, diskResourceProperty, diskMachineProperty, diskImageProperty)
		if err != nil {
			return nil, err
		}
		image := p.Generation.Machine.Spec.ImageSHA256
		if v.Role == "data" {
			image = "none"
		}
		for key, value := range map[string]string{storageOwnerProperty: p.Store.ID, storageRoleProperty: v.Role, diskResourceProperty: v.ID, diskMachineProperty: p.Generation.Machine.ID, diskImageProperty: image} {
			if props[key] != (zfsProperty{value, "local"}) {
				return nil, ErrGenerationRetirement
			}
		}
		if props["type"].value != "volume" || props["guid"].value != v.GUID || props["volsize"].value != strconv.FormatInt(v.Bytes, 10) || props["readonly"].value != "off" || props["volmode"].value != "dev" || props["sync"].value != "standard" {
			return nil, ErrGenerationRetirement
		}
	}
	out, err := n.storage.command(ctx, "zfs", "list", "-H", "-p", "-r", "-t", "filesystem,volume,snapshot,bookmark", "-o", "name,guid,type,"+checkpointGenerationProperty+","+diskMachineProperty+","+diskResourceProperty, n.storage.pool.name())
	if err != nil {
		return nil, err
	}
	found := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		fields := strings.Split(line, "\t")
		if len(fields) != 6 || !validDiskGUID(fields[1]) {
			return nil, ErrGenerationRetirement
		}
		related := fields[3] == p.Generation.ID
		for _, expected := range p.Objects {
			related = related || fields[0] == expected.Name || fields[1] == expected.GUID || fields[5] == expected.ID
		}
		if !related {
			continue
		}
		i := slices.IndexFunc(p.Objects, func(o StorageCleanupObject) bool { return o.Name == fields[0] })
		if i < 0 || found[fields[0]] || fields[1] != p.Objects[i].GUID || fields[2] != "snapshot" || fields[3] != p.Generation.ID || fields[4] != p.Generation.Machine.ID || fields[5] != p.Objects[i].ID {
			return nil, ErrGenerationRetirement
		}
		found[fields[0]] = true
	}
	objects := []StorageCleanupObject{}
	for i, o := range p.Objects {
		if !found[o.Name] {
			continue
		}
		guid, err := n.InspectStorageSnapshot(ctx, p.Store, p.Generation, i)
		if err != nil || guid != o.GUID {
			return nil, errors.Join(ErrGenerationRetirement, err)
		}
		props, err := n.storage.properties(ctx, o.Name, "clones", "userrefs", "defer_destroy")
		if err != nil || props["clones"].value != "-" || props["userrefs"].value != "0" || props["defer_destroy"].value != "off" {
			return nil, errors.Join(ErrGenerationRetirement, err)
		}
		objects = append(objects, o)
	}
	return objects, nil
}

func (n nativeDisks) RemoveGenerationRetirement(ctx context.Context, p GenerationRetirementPlan) error {
	for _, o := range p.Objects {
		current, err := n.ReviewGenerationRetirement(ctx, p)
		if err != nil {
			return err
		}
		if err := requireCleanupStorageRemainder(current, p.Objects); err != nil {
			return err
		}
		index := slices.IndexFunc(current, func(v StorageCleanupObject) bool { return v.Name == o.Name })
		if index < 0 {
			continue
		}
		if !reflect.DeepEqual(current[index], o) {
			return ErrGenerationRetirement
		}
		if _, err := n.storage.command(ctx, "zfs", "destroy", o.Name); err != nil {
			return err
		}
		if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
			return err
		}
	}
	if _, err := n.storage.command(ctx, "zpool", "sync", n.storage.pool.name()); err != nil {
		return err
	}
	current, err := n.ReviewGenerationRetirement(ctx, p)
	if err != nil || len(current) != 0 {
		return errors.Join(ErrGenerationRetirement, err)
	}
	return nil
}
