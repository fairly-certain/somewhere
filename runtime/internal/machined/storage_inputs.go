package machined

import (
	"context"
	"errors"
)

// Caller holds storageMu and launchMu. Journal state alone cannot establish
// inactivity, and an opening guest stream still owns execution exclusion.
func (r *Registry) stoppedStorageInputs(ctx context.Context, machineID, generationOwner, suspensionOwner string) (Machine, StoragePool, RootDisk, error) {
	if err := r.machineWorkBusy(ctx, machineID, suspensionOwner); err != nil {
		return Machine{}, StoragePool{}, RootDisk{}, err
	}
	if err := r.rootCheckpointInputsBusy(ctx, machineID); err != nil {
		return Machine{}, StoragePool{}, RootDisk{}, err
	}
	if err := r.diskGenerationBusy(ctx, machineID, generationOwner); err != nil {
		return Machine{}, StoragePool{}, RootDisk{}, err
	}
	if r.guestStreams[machineID] != 0 {
		return Machine{}, StoragePool{}, RootDisk{}, ErrDataVolume
	}
	var pendingExports int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM portable_exports WHERE machine_id=? AND stage<>'ready'", machineID).Scan(&pendingExports); err != nil || pendingExports != 0 {
		return Machine{}, StoragePool{}, RootDisk{}, errors.Join(ErrDataVolume, err)
	}
	machine, err := r.Machine(ctx, machineID)
	if err != nil || !storagePurposeEligible(machine.Spec) {
		return Machine{}, StoragePool{}, RootDisk{}, errors.Join(ErrDataVolume, err)
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return Machine{}, StoragePool{}, RootDisk{}, err
	}
	for _, a := range attempts {
		if a.MachineID != machineID {
			continue
		}
		if !launchTerminal(a.Stage) || r.preparations[a.ID] != nil {
			return Machine{}, StoragePool{}, RootDisk{}, ErrDataVolume
		}
		observation, err := r.launcher.Observe(ctx, a)
		if err != nil || !observation.Inactive {
			return Machine{}, StoragePool{}, RootDisk{}, errors.Join(ErrDataVolume, err)
		}
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" {
		return Machine{}, StoragePool{}, RootDisk{}, errors.Join(ErrDataVolume, err)
	}
	root, err := r.rootDisk(ctx, machineID)
	if err != nil || root == nil || root.Stage != "ready" {
		return Machine{}, StoragePool{}, RootDisk{}, errors.Join(ErrDataVolume, err)
	}
	if _, err := r.inspectRootLineage(ctx, machine, *store, *root); err != nil {
		return Machine{}, StoragePool{}, RootDisk{}, err
	}
	return machine, *store, *root, nil
}
