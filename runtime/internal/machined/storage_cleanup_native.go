package machined

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

func (p StorageCleanupPlan) relatedStorage(name, guid, machine, resource string) bool {
	if machine == p.Machine.ID {
		return true
	}
	if p.Root != nil {
		rootName, err := rootVolumeName(p.poolName(), *p.Root)
		if err != nil {
			return true
		}
		if name == rootName || strings.HasPrefix(name, rootName+"/") || strings.HasPrefix(name, rootName+"@") || strings.HasPrefix(name, rootName+"#") || guid == p.Root.GUID || resource == p.Root.ID {
			return true
		}
	}
	for _, cp := range p.Checkpoints {
		if guid == cp.SnapshotGUID || resource == cp.ID {
			return true
		}
	}
	for _, g := range p.DiskGenerations {
		for _, s := range g.Snapshots {
			if guid == s.GUID && s.GUID != "" || resource == s.ID {
				return true
			}
		}
	}
	for _, v := range p.DataVolumes {
		volumeName, err := dataVolumeName(p.poolName(), v)
		if err != nil || name == volumeName || strings.HasPrefix(name, volumeName+"/") || strings.HasPrefix(name, volumeName+"@") || strings.HasPrefix(name, volumeName+"#") || guid == v.GUID || resource == v.ID {
			return true
		}
	}
	return false
}

// Enumerate the entire owned pool, including renamed objects, scratch clones,
// nested filesystems and bookmarks. A graph not described by the journal is
// a blocker, never an implicit child selected by recursive deletion.
func (n nativeDisks) cleanupStorageEntries(ctx context.Context, p StorageCleanupPlan) (map[string]string, error) {
	if err := validateStorageCleanupPlan(p); err != nil {
		return nil, err
	}
	if p.Store == nil {
		return map[string]string{}, nil
	}
	if err := n.parent(ctx, *p.Store, "machines"); err != nil {
		return nil, err
	}
	output, err := n.storage.command(ctx, "zfs", "list", "-H", "-p", "-r", "-t", "filesystem,volume,snapshot,bookmark", "-o", "name,guid,type,"+diskMachineProperty+","+diskResourceProperty, n.storage.pool.name())
	if err != nil {
		return nil, err
	}
	names, err := p.objectNames()
	if err != nil {
		return nil, err
	}
	found := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
		parts := strings.Split(line, "\t")
		if len(parts) != 5 || !validDiskGUID(parts[1]) {
			return nil, ErrPersistentStorage
		}
		if !p.relatedStorage(parts[0], parts[1], parts[3], parts[4]) {
			continue
		}
		if names[parts[0]] == "" || names[parts[0]] != parts[4] || parts[3] != p.Machine.ID || found[parts[0]] != "" {
			return nil, ErrPersistentStorage
		}
		expectedType := "snapshot"
		if p.Root != nil && parts[4] == p.Root.ID || slices.ContainsFunc(p.DataVolumes, func(v DataVolume) bool { return v.ID == parts[4] }) {
			expectedType = "volume"
		}
		if parts[2] != expectedType {
			return nil, ErrPersistentStorage
		}
		found[parts[0]] = parts[1]
	}
	return found, nil
}

func (n nativeDisks) ReviewStorageCleanup(ctx context.Context, p StorageCleanupPlan) ([]StorageCleanupObject, error) {
	found, err := n.cleanupStorageEntries(ctx, p)
	if err != nil {
		return nil, err
	}
	objects := []StorageCleanupObject{}
	if p.Root != nil {
		name, err := rootVolumeName(p.poolName(), *p.Root)
		if err != nil {
			return nil, err
		}
		if found[name] != "" {
			observed, err := n.observeRoot(ctx, *p.Store, p.origin(), *p.Root)
			if err != nil || p.Root.GUID != "" && observed.GUID != p.Root.GUID || observed.GUID != found[name] || observed.Bytes < p.origin().capacityBytes() || observed.Bytes > p.Root.CapacityBytes || p.Root.Stage == "ready" && observed.Bytes != p.Root.CapacityBytes {
				return nil, errors.Join(ErrStorageConflict, err)
			}
			// OpenZFS can also destroy the origin when its final clone is removed
			// and deferred destruction was enabled. Never acquire that authority.
			source, err := p.origin().snapshotName(p.poolName())
			if err != nil {
				return nil, err
			}
			properties, err := n.storage.properties(ctx, source, "defer_destroy")
			if err != nil || properties["defer_destroy"].value != "off" {
				return nil, errors.Join(ErrStorageConflict, err)
			}
			objects = append(objects, StorageCleanupObject{ID: p.Root.ID, Name: name, Role: "root", GUID: observed.GUID, Bytes: observed.Bytes})
		}
	}
	for _, cp := range p.Checkpoints {
		name, err := checkpointName(p.poolName(), cp)
		if err != nil {
			return nil, err
		}
		if found[name] == "" {
			continue
		}
		guid, err := n.InspectCheckpoint(ctx, *p.Store, cp)
		if err != nil || guid != found[name] {
			return nil, errors.Join(ErrStorageConflict, err)
		}
		properties, err := n.storage.properties(ctx, name, "clones", "userrefs", "defer_destroy")
		if err != nil || properties["clones"].value != "-" || properties["userrefs"].value != "0" || properties["defer_destroy"].value != "off" {
			return nil, errors.Join(ErrStorageConflict, err)
		}
		objects = append(objects, StorageCleanupObject{ID: cp.ID, Name: name, Role: "checkpoint", GUID: guid, Bytes: cp.Root.CapacityBytes})
	}
	for _, v := range p.DataVolumes {
		name, err := dataVolumeName(p.poolName(), v)
		if err != nil {
			return nil, err
		}
		if found[name] == "" {
			continue
		}
		observed, err := n.observeDataVolume(ctx, *p.Store, v)
		if err != nil || observed.GUID != found[name] {
			return nil, errors.Join(ErrStorageConflict, err)
		}
		objects = append(objects, StorageCleanupObject{ID: v.ID, Name: name, Role: "data", GUID: observed.GUID, Bytes: observed.Bytes})
	}

	for _, g := range p.DiskGenerations {
		for i, s := range g.Snapshots {
			name, err := storageSnapshotName(p.poolName(), g, i)
			if err != nil {
				return nil, err
			}
			if found[name] == "" {
				continue
			}
			guid, err := n.InspectStorageSnapshot(ctx, *p.Store, g, i)
			if err != nil || guid != found[name] {
				return nil, errors.Join(ErrStorageConflict, err)
			}
			properties, err := n.storage.properties(ctx, name, "clones", "userrefs", "defer_destroy")
			if err != nil || properties["clones"].value != "-" || properties["userrefs"].value != "0" || properties["defer_destroy"].value != "off" {
				return nil, errors.Join(ErrStorageConflict, err)
			}
			objects = append(objects, StorageCleanupObject{ID: s.ID, Name: name, Role: "volume-checkpoint", GUID: guid, Bytes: g.Layout.Storage.Volumes[i].Bytes})
		}
	}
	slices.SortFunc(objects, func(a, b StorageCleanupObject) int { return strings.Compare(a.Name, b.Name) })
	return objects, nil
}

func requireCleanupStorageRemainder(current, reviewed []StorageCleanupObject) error {
	for _, object := range current {
		index := slices.IndexFunc(reviewed, func(original StorageCleanupObject) bool { return original.Name == object.Name })
		if index < 0 || !reflect.DeepEqual(object, reviewed[index]) {
			return ErrStorageConflict
		}
	}
	return nil
}

func (n nativeDisks) RemoveStorageCleanup(ctx context.Context, p StorageCleanupPlan, reviewed []StorageCleanupObject) error {
	// Recheck the complete graph before the first effect, then again after each
	// deletion before the next object. A lost deletion reply is recovered by
	// positive current absence.
	current, err := n.ReviewStorageCleanup(ctx, p)
	if err != nil {
		return err
	}
	if err := requireCleanupStorageRemainder(current, reviewed); err != nil {
		return err
	}
	return n.removeReviewedStorage(ctx, p, current, reviewed)
}

// RemoveReviewedStorageCleanup removes objects immediately after ReviewStorageCleanup
// succeeded under the same storage lock, avoiding a duplicate full-pool `zfs list`
// sweep before the first deletion while still re-reviewing between multi-object
// deletions and positively verifying absence afterward.
func (n nativeDisks) RemoveReviewedStorageCleanup(ctx context.Context, p StorageCleanupPlan, reviewed []StorageCleanupObject) error {
	return n.removeReviewedStorage(ctx, p, reviewed, reviewed)
}

func (n nativeDisks) removeReviewedStorage(ctx context.Context, p StorageCleanupPlan, current, reviewed []StorageCleanupObject) error {
	stale := false
	// Snapshots precede the volume. Every command names exactly one object and
	// keeps native busy, dependent-clone and hold protections enabled. OpenZFS
	// commits each destroy synchronously via dsl_sync_task before returning, and
	// InspectStorageCleanupAbsent verifies positive absence across the pool.
	for _, role := range []string{"checkpoint", "volume-checkpoint", "data", "root"} {
		for _, object := range reviewed {
			if object.Role != role {
				continue
			}
			if stale {
				var err error
				current, err = n.ReviewStorageCleanup(ctx, p)
				if err != nil {
					return err
				}
				if err := requireCleanupStorageRemainder(current, reviewed); err != nil {
					return err
				}
				stale = false
			}
			if !slices.ContainsFunc(current, func(o StorageCleanupObject) bool { return o.Name == object.Name }) {
				continue
			}
			if _, err := n.storage.command(ctx, "zfs", "destroy", object.Name); err != nil {
				return fmt.Errorf("checked storage removal: %w", err)
			}
			stale = true
		}
	}
	return n.InspectStorageCleanupAbsent(ctx, p)
}
func (n nativeDisks) InspectStorageCleanupAbsent(ctx context.Context, p StorageCleanupPlan) error {
	found, err := n.cleanupStorageEntries(ctx, p)
	if err != nil {
		return err
	}
	if len(found) != 0 {
		return ErrStorageConflict
	}
	return nil
}
