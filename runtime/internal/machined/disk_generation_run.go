package machined

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"time"
)

func (r *Registry) previousDiskGeneration(ctx context.Context, machine string, q DiskGenerationRequest, actor uint32, suspension string) (DiskGeneration, error) {
	var id string
	if err := r.db.QueryRowContext(ctx, "SELECT id FROM disk_generations WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id); err != nil {
		return DiskGeneration{}, err
	}
	p, err := r.diskGeneration(ctx, id)
	if err != nil || p.Machine.ID != machine || p.Layout.ID != q.LayoutID || p.SuspensionID != suspension || p.SealID != "" {
		return DiskGeneration{}, errors.Join(ErrDiskGeneration, err)
	}
	return p, nil
}
func (r *Registry) reserveDiskGeneration(ctx context.Context, machine string, q DiskGenerationRequest, actor uint32, suspension string) (DiskGeneration, StoragePool, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	p, err := r.previousDiskGeneration(ctx, machine, q, actor, suspension)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return p, StoragePool{}, err
	}
	definition, store, root, err := r.stoppedStorageInputs(ctx, machine, p.ID, suspension)
	if err != nil {
		return p, store, err
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || head.Layout == nil || head.Layout.ID != q.LayoutID || p.ID != "" && (!reflect.DeepEqual(p.Layout, *head.Layout) || p.Machine != definition) {
		return p, store, errors.Join(ErrDiskGeneration, err)
	}
	if err := r.reviewSelectedStorage(ctx, root, head.Layout); err != nil {
		return p, store, err
	}
	if p.ID != "" {
		return p, store, nil
	}
	id, err := newResourceID()
	if err != nil {
		return p, store, err
	}
	now := time.Now().UTC()
	p = DiskGeneration{SuspensionID: suspension, ID: id, Machine: definition, Layout: *head.Layout, ActorUID: actor, RequestID: q.RequestID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	for range p.Layout.Storage.Volumes {
		id, err := newResourceID()
		if err != nil {
			return p, store, err
		}
		p.Snapshots = append(p.Snapshots, VolumeCheckpoint{ID: id})
	}
	if err := validateDiskGeneration(p); err != nil {
		return p, store, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return p, store, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertDiskGeneration(ctx, tx, p); err != nil {
		return p, store, err
	}
	return p, store, tx.Commit()
}

// CheckpointStorage creates a complete disk-only generation from a positively
// inactive source. storageMu excludes layout changes and launchMu is released
// after durable intent, so unrelated stop requests remain available.
func (r *Registry) CheckpointStorage(ctx context.Context, machine string, q DiskGenerationRequest, actor uint32) (DiskGeneration, error) {
	if !importIDPattern.MatchString(machine) || validateDiskGenerationRequest(q) != nil {
		return DiskGeneration{}, ErrDiskGeneration
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	return r.checkpointStorageLocked(ctx, machine, q, actor, "")
}
func (r *Registry) checkpointStorageLocked(ctx context.Context, machine string, q DiskGenerationRequest, actor uint32, suspension string) (DiskGeneration, error) {
	if suspension != "" {
		op, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", suspension))
		if err != nil || op.Machine.ID != machine || op.Stage != "checkpointing" || op.ActorUID != actor || op.CheckpointRequestID != q.RequestID || op.Source.Plan.StorageLayout == nil || op.Source.Plan.StorageLayout.ID != q.LayoutID {
			return DiskGeneration{}, errors.Join(ErrDiskGeneration, err)
		}
		if err := r.suspensionBusy(ctx, machine, suspension); err != nil {
			return DiskGeneration{}, err
		}
	}
	if err := r.destructionBusy(ctx, machine); err != nil {
		return DiskGeneration{}, err
	}
	p, err := r.previousDiskGeneration(ctx, machine, q, actor, suspension)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return p, err
	}
	if err == nil && p.Stage == "ready" {
		store, err := r.storageRecord(ctx)
		if err != nil || store == nil || store.Stage != "ready" || store.ID != p.Layout.Storage.Volumes[0].StoreID {
			return p, errors.Join(ErrDiskGeneration, err)
		}
		return p, r.verifyDiskGeneration(ctx, *store, p)
	}
	p, store, err := r.reserveDiskGeneration(ctx, machine, q, actor, suspension)
	if err != nil {
		return p, errors.Join(ErrDiskGeneration, err)
	}
	return r.captureDiskGeneration(ctx, p, store)
}

func (r *Registry) captureDiskGeneration(ctx context.Context, p DiskGeneration, store StoragePool) (DiskGeneration, error) {
	fail := func(cause error) (DiskGeneration, error) {
		p.ErrorCode, p.UpdatedAt = "disk-generation-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return p, errors.Join(ErrDiskGeneration, cause, r.saveDiskGeneration(cleanup, p))
	}
	for i, s := range p.Snapshots {
		if s.GUID != "" {
			if guid, err := r.diskHost.InspectStorageSnapshot(ctx, store, p, i); err != nil || guid != s.GUID {
				return fail(errors.Join(ErrDiskGeneration, err))
			}
			continue
		}
		guid, err := r.diskHost.CreateStorageSnapshot(ctx, store, p, i)
		if err != nil || !validDiskGUID(guid) {
			return fail(errors.Join(ErrDiskGeneration, err))
		}
		next := p
		next.Snapshots = append([]VolumeCheckpoint(nil), p.Snapshots...)
		next.Snapshots[i].GUID = guid
		next.ErrorCode = ""
		next.UpdatedAt = time.Now().UTC()
		if err := r.saveDiskGeneration(ctx, next); err != nil {
			return fail(err)
		}
		p = next
	}
	if err := r.verifyDiskGeneration(ctx, store, p); err != nil {
		return fail(err)
	}
	root, err := r.rootDisk(ctx, p.Machine.ID)
	if err != nil || root == nil {
		return fail(errors.Join(ErrDiskGeneration, err))
	}
	if err := r.reviewSelectedStorage(ctx, *root, &p.Layout); err != nil {
		return fail(err)
	}
	ready := p
	ready.Stage, ready.ErrorCode, ready.UpdatedAt = "ready", "", time.Now().UTC()
	if err := r.saveDiskGeneration(ctx, ready); err != nil {
		return fail(err)
	}
	return ready, nil
}
func (r *Registry) verifyDiskGeneration(ctx context.Context, store StoragePool, p DiskGeneration) error {
	if err := r.generationRetirementAvailable(ctx, p.ID); err != nil {
		return errors.Join(err, fmt.Errorf("disk generation %s is retired or retiring", p.ID))
	}
	for i, s := range p.Snapshots {
		guid, err := r.diskHost.InspectStorageSnapshot(ctx, store, p, i)
		if err != nil || s.GUID == "" || guid != s.GUID {
			name, _ := storageSnapshotName(store.PoolName, p, i)
			cause := fmt.Errorf("snapshot %s (GUID %s) of disk generation %s is missing or changed", name, s.GUID, p.ID)
			if err == nil {
				cause = fmt.Errorf("snapshot %s of disk generation %s has GUID %s, recorded %s", name, p.ID, guid, s.GUID)
			}
			return errors.Join(ErrDiskGeneration, cause, err)
		}
	}
	return nil
}
