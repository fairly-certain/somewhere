package machined

import (
	"context"
	"errors"
	"time"
)

// Allow a slow complete copy and readback while keeping caller cancellation.
// The bound scales with capacity; it is not a throughput promise.
func rootRestoreTimeout(capacity int64) time.Duration {
	return diskPrepareTimeout + time.Duration(capacity/(32<<20))*3*time.Second
}

func (r *Registry) restoreInactive(ctx context.Context, machine string) error {
	attempts, err := r.Launches(ctx)
	if err != nil {
		return err
	}
	for _, attempt := range attempts {
		if attempt.MachineID != machine {
			continue
		}
		if !launchTerminal(attempt.Stage) {
			return ErrRootRestore
		}
		observation, err := r.launcher.Observe(ctx, attempt)
		if err != nil || !observation.Inactive {
			return errors.Join(ErrRootRestore, err)
		}
	}
	return nil
}

// RestoreRoot preserves the current disk before any overwrite. Its retained
// intent excludes future writers even if copying or publication is interrupted.
func (r *Registry) RestoreRoot(ctx context.Context, machine, checkpoint, request string, actor uint32) (RootRestore, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if err := r.destructionBusy(ctx, machine); err != nil {
		return RootRestore{}, err
	}
	item, err := r.reserveRootRestore(ctx, machine, checkpoint, request, actor)
	if err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(item.Root.CapacityBytes))
	defer cancel()
	fail := func(cause error) (RootRestore, error) {
		if item.Stage == "ready" {
			return item, errors.Join(ErrRootRestore, cause)
		}
		item.ErrorCode, item.UpdatedAt = "root-restore-"+item.Stage+"-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrRootRestore, cause, r.saveRootRestore(cleanup, item))
	}
	_, current, source, err := r.rootRestoreInputs(ctx, machine, checkpoint)
	if err != nil || current != item.Root || source != item.Source {
		return fail(errors.Join(ErrRootRestore, err))
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != item.Root.StoreID {
		return fail(errors.Join(ErrRootRestore, err))
	}
	origin, err := r.inspectRootLineage(ctx, item.Machine, *store, item.Root)
	if err != nil {
		return fail(err)
	}
	if guid, err := r.diskHost.InspectCheckpoint(ctx, *store, item.Source); err != nil || guid != item.Source.SnapshotGUID {
		return fail(errors.Join(ErrRootRestore, err))
	}
	if item.Stage == "ready" {
		before, err := r.rootCheckpoint(ctx, item.PreservationCheckpointID)
		if err != nil || before.Stage != "ready" || before.Root != item.Root || before.Machine.ID != item.Machine.ID || before.RequestID != item.PreservationCheckpointID {
			return item, errors.Join(ErrRootRestore, err)
		}
		if guid, err := r.diskHost.InspectCheckpoint(ctx, *store, before); err != nil || guid != before.SnapshotGUID {
			return item, errors.Join(ErrRootRestore, err)
		}
		return item, nil
	}
	if err := r.restoreInactive(ctx, machine); err != nil {
		return fail(err)
	}
	advance := func(stage string) error {
		item.Stage, item.ErrorCode, item.UpdatedAt = stage, "", time.Now().UTC()
		return r.saveRootRestore(ctx, item)
	}
	if item.Stage == "preserving" {
		before, err := r.checkpointRootLocked(ctx, machine, item.PreservationCheckpointID, actor)
		if err != nil || before.Stage != "ready" || before.Root != item.Root {
			return fail(errors.Join(ErrRootRestore, err))
		}
		if err := advance("preparing"); err != nil {
			return item, err
		}
	}
	if item.Stage == "preparing" || item.Stage == "copying" {
		prepared, err := r.diskHost.PrepareRestoreSource(ctx, *store, origin, item)
		if item.ScratchGUID != "" && prepared.GUID != "" && prepared.GUID != item.ScratchGUID {
			return fail(ErrRootRestore)
		}
		if prepared.GUID != "" {
			item.ScratchGUID = prepared.GUID
		}
		if err != nil {
			return fail(err)
		}
		if item.Stage == "copying" && prepared.Filesystem != item.SourceFilesystem {
			return fail(ErrRootRestore)
		}
		item.SourceFilesystem = prepared.Filesystem
		if err := advance("copying"); err != nil {
			return item, err
		}
		copied, err := r.diskHost.CopyRestoredRoot(ctx, *store, origin, item)
		item.Copy = copied
		if err != nil {
			return fail(err)
		}
		if err := advance("cleanup"); err != nil {
			return item, err
		}
	}
	if item.Stage == "cleanup" {
		if err := r.diskHost.CleanupRestoreSource(ctx, *store, item); err != nil {
			return fail(err)
		}
		if err := advance("ready"); err != nil {
			return item, err
		}
	}
	return item, nil
}

// AbandonRootRestore is safe only before the first copy intent. An uncertain
// or partial copy must finish from its immutable source instead of booting.
func (r *Registry) AbandonRootRestore(ctx context.Context, id string, actor uint32) (RootRestore, error) {
	if !importIDPattern.MatchString(id) {
		return RootRestore{}, ErrRootRestore
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	item, err := scanRootRestore(r.db.QueryRowContext(ctx, "SELECT "+rootRestoreColumns+" FROM root_restores WHERE id=?", id))
	if err != nil {
		return item, err
	}
	if item.ActorUID != actor {
		return item, ErrRootRestore
	}
	if item.Stage == "abandoned" {
		return item, nil
	}
	if item.Stage != "preserving" && item.Stage != "preparing" {
		return item, ErrRootRestore
	}
	_, current, source, err := r.rootRestoreInputs(ctx, item.Machine.ID, item.Source.ID)
	if err != nil || current != item.Root || source != item.Source {
		return item, errors.Join(ErrRootRestore, err)
	}
	if err := r.restoreInactive(ctx, item.Machine.ID); err != nil {
		return item, err
	}
	if _, err := r.checkpointRootLocked(ctx, item.Machine.ID, item.PreservationCheckpointID, actor); err != nil {
		return item, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.ID != item.Root.StoreID {
		return item, errors.Join(ErrRootRestore, err)
	}
	if err := r.diskHost.CleanupRestoreSource(ctx, *store, item); err != nil {
		return item, err
	}
	item.Stage, item.ErrorCode, item.UpdatedAt = "abandoned", "", time.Now().UTC()
	return item, r.saveRootRestore(ctx, item)
}
