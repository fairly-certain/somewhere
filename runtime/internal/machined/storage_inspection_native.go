package machined

import (
	"context"
	"errors"
	"strings"
)

type checkedStorageGraph struct {
	machine string
	volumes map[string]PersistentVolume
	readers map[string]checkpointReader
}

func compileStorageInspection(store StoragePool, inspection storageInspection) (checkedStorageGraph, error) {
	graph := checkedStorageGraph{machine: inspection.Storage.MachineID, volumes: map[string]PersistentVolume{}, readers: map[string]checkpointReader{}}
	if err := validateStorageFootprint(inspection.Storage); err != nil {
		return graph, err
	}
	for _, v := range inspection.Storage.Volumes {
		name, err := machineVolumeName(store.PoolName, v.ID, graph.machine)
		if err != nil || v.StoreID != store.ID {
			return graph, errors.Join(ErrPersistentStorage, err)
		}
		graph.volumes[name] = v
	}
	for _, reader := range inspection.Readers {
		name, err := reader.name(store.PoolName)
		origin, sourceErr := reader.origin(store.PoolName)
		if err != nil || sourceErr != nil || origin.machine.ID != graph.machine || graph.readers[name].ID != "" {
			return graph, errors.Join(ErrPersistentStorage, err)
		}
		graph.readers[name] = reader
	}
	return graph, nil
}

func (g checkedStorageGraph) related(name, guid, resource, machine string) bool {
	if machine == g.machine {
		return true
	}
	for expected, v := range g.volumes {
		if name == expected || strings.HasPrefix(name, expected+"/") || guid == v.GUID || resource == v.ID {
			return true
		}
	}
	for expected, reader := range g.readers {
		if name == expected || strings.HasPrefix(name, expected+"/") || guid == reader.GUID || resource == reader.ID {
			return true
		}
	}
	return false
}

func (n nativeDisks) inspectStorageReaderRow(ctx context.Context, store StoragePool, reader checkpointReader, row []string) error {
	actual, err := n.inspectCheckpointReader(ctx, store, reader)
	if err != nil {
		return err
	}
	origin, err := reader.origin(store.PoolName)
	if err != nil {
		return err
	}
	size, err := zfsNumber(row[2])
	if err != nil || size > 65536<<30 {
		return errors.Join(ErrPersistentStorage, err)
	}
	if actual.GUID != row[1] || actual.Bytes != int64(size) || row[3] != store.ID || row[4] != reader.ID || row[5] != reader.Purpose+"-source" || row[6] != origin.machine.ID {
		return errors.Join(ErrPersistentStorage, err)
	}
	return nil
}

func (n nativeDisks) checkStorageRows(ctx context.Context, store StoragePool, graph checkedStorageGraph, output string) error {
	seen := map[string]bool{}
	found := 0
	for _, line := range strings.Split(strings.TrimSuffix(output, "\n"), "\n") {
		row := strings.Split(line, "\t")
		if len(row) != 7 || !validDiskGUID(row[1]) || seen[row[0]] {
			return ErrPersistentStorage
		}
		if reader, ok := graph.readers[row[0]]; ok {
			if err := n.inspectStorageReaderRow(ctx, store, reader, row); err != nil {
				return err
			}
			seen[row[0]] = true
			continue
		}
		if !graph.related(row[0], row[1], row[4], row[6]) {
			continue
		}
		size, err := zfsNumber(row[2])
		if err != nil || size > 65536<<30 {
			return ErrPersistentStorage
		}
		want, exists := graph.volumes[row[0]]
		// Keys describe logical attachment slots. Native identity binds them to
		// the registered resource, GUID, owner and capacity below.
		actual := PersistentVolume{ID: row[4], Key: want.Key, Role: row[5], StoreID: row[3], GUID: row[1], Bytes: int64(size)}
		if !exists || row[6] != graph.machine || actual != want {
			return ErrPersistentStorage
		}
		seen[row[0]] = true
		found++
	}
	if found != len(graph.volumes) {
		return ErrPersistentStorage
	}
	return nil
}

func (n nativeDisks) InspectStorageLayout(ctx context.Context, store StoragePool, inspection storageInspection) error {
	graph, err := compileStorageInspection(store, inspection)
	if err != nil {
		return err
	}
	if err := n.parent(ctx, store, "machines"); err != nil {
		return err
	}
	// Search the whole pool so a moved resource or lost machine tag cannot
	// hide an expected device. Registered readers get their own full inspection.
	output, err := n.storage.command(ctx, "zfs", "list", "-H", "-p", "-r", "-t", "volume", "-o", "name,guid,volsize,"+storageOwnerProperty+","+diskResourceProperty+","+storageRoleProperty+","+diskMachineProperty, n.storage.pool.name())
	if err != nil {
		return err
	}
	return n.checkStorageRows(ctx, store, graph, output)
}
