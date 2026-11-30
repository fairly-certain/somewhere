package machined

import (
	"context"
	"errors"
)

// PersistentStorage accounts for runtime-managed block devices. It does not
// discover external filesystems mounted inside a guest or preserve snapshots.
// Unsupported layouts fail instead of producing a partial device inventory.
type PersistentStorage struct {
	Layout    int                `json:"layout" yaml:"layout"`
	MachineID string             `json:"machine_id" yaml:"machine_id"`
	Volumes   []PersistentVolume `json:"volumes" yaml:"volumes"`
}
type PersistentVolume struct {
	Key     string `json:"key,omitempty" yaml:"key,omitempty"`
	ID      string `json:"id" yaml:"id"`
	Role    string `json:"role" yaml:"role"`
	StoreID string `json:"store_id" yaml:"store_id"`
	GUID    string `json:"guid" yaml:"guid"`
	Bytes   int64  `json:"bytes" yaml:"bytes"`
}

var ErrPersistentStorage = errors.New("persistent block storage is unaccounted for or differs from the supported layout")

func rootStorage(root RootDisk) PersistentStorage {
	return PersistentStorage{Layout: 1, MachineID: root.MachineID, Volumes: []PersistentVolume{{ID: root.ID, Role: "root", StoreID: root.StoreID, GUID: root.GUID, Bytes: root.CapacityBytes}}}
}
func (r *Registry) PersistentStorage(ctx context.Context, id string) (PersistentStorage, error) {
	if err := r.stagedDataVolumes(ctx, id); err != nil {
		return PersistentStorage{}, errors.Join(ErrPersistentStorage, err)
	}
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return PersistentStorage{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" {
		return PersistentStorage{}, errors.Join(ErrPersistentStorage, err)
	}
	root, err := r.rootDisk(ctx, id)
	if err != nil || root == nil || root.Stage != "ready" {
		return PersistentStorage{}, errors.Join(ErrPersistentStorage, err)
	}
	if _, err := r.inspectRootLineage(ctx, machine, *store, *root); err != nil {
		return PersistentStorage{}, err
	}
	if err := r.validateRootStorageLayout(ctx, machine, *root); err != nil {
		return PersistentStorage{}, err
	}
	expected := rootStorage(*root)
	if err := r.inspectStorageLayout(ctx, *store, expected); err != nil {
		return PersistentStorage{}, err
	}
	return expected, nil
}
func (r *Registry) validateRootStorageLayout(ctx context.Context, machine Machine, root RootDisk) error {
	attempts, err := r.Launches(ctx)
	if err != nil {
		return errors.Join(ErrPersistentStorage, err)
	}
	for _, attempt := range attempts {
		if attempt.MachineID != machine.ID || unpreparedColdAttempt(attempt) {
			continue
		}
		if attempt.Plan.Root.ID != root.ID || attempt.Plan.Root.GUID != root.GUID || !matchesLaunchStorage(attempt.Plan) {
			return ErrPersistentStorage
		}
	}
	return nil
}
