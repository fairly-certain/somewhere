package machined

import "context"

// Readers are owned temporary checkpoint clones, never guest attachments.
// Native inspection must verify a present reader against its journal rather
// than ignoring every volume that merely carries a scratch-looking role.
type storageInspection struct {
	Storage PersistentStorage
	Readers []checkpointReader
}

func (r *Registry) inspectStorageLayout(ctx context.Context, store StoragePool, storage PersistentStorage) error {
	inspection := storageInspection{Storage: storage}
	exports, err := r.PortableExports(ctx)
	if err != nil {
		return err
	}
	for _, item := range exports {
		if item.sourceMachine().ID == storage.MachineID {
			for i := range item.Storage.Volumes {
				inspection.Readers = append(inspection.Readers, exportReader(item, i))
			}
		}
	}
	restores, err := r.RootRestores(ctx)
	if err != nil {
		return err
	}
	for _, item := range restores {
		if item.Source.Machine.ID == storage.MachineID {
			inspection.Readers = append(inspection.Readers, restoreReader(item))
		}
	}
	return r.diskHost.InspectStorageLayout(ctx, store, inspection)
}
