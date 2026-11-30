package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

func (r *Registry) reserveBuilderStorage(ctx context.Context, q BuilderStorageRequest, actor uint32) (BuilderStorage, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM builder_storage WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id)
	if err == nil {
		b, err := r.builderStorage(ctx, id)
		if err != nil {
			return b, errors.Join(ErrBuilderStorage, err)
		}
		if !sameBuilderRequest(b.Request, q) {
			return b, errors.Join(ErrBuilderStorage, fmt.Errorf("request %s already names builder storage %s with a different specification; use a new request ID", q.RequestID, b.ID))
		}
		return b, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return BuilderStorage{}, err
	}
	image, err := r.reviewReusableBuilderImage(ctx, q)
	if err != nil {
		return BuilderStorage{}, failedAt(builderStepImageAdmission, err)
	}
	if image != nil {
		q.ImagePolicy = image.Policy
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" {
		return BuilderStorage{}, errors.Join(ErrBuilderStorage, errors.New("the owned storage pool is not ready"), err)
	}
	bytes := int64(q.Spec.DiskGiB) << 30
	for _, d := range q.Data {
		bytes += d.CapacityBytes
	}
	if bytes > int64(store.Request.CapacityGiB)<<30 {
		return BuilderStorage{}, errors.Join(ErrBuilderStorage, fmt.Errorf("builder disks need %d bytes, more than the owned pool's %d GiB", bytes, store.Request.CapacityGiB))
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return BuilderStorage{}, err
	}
	// Fail obvious RAM pressure before allocating disks. This is a preflight,
	// not a memory reservation; the real launch admits memory again. Like every
	// other admission, only attempts that can still hold memory are commitments.
	if _, err := r.admitLaunch(ctx, builderStorageSpec(q), activeLaunches(attempts)); err != nil {
		return BuilderStorage{}, errors.Join(ErrBuilderStorage, err)
	}
	id, err = newResourceID()
	if err != nil {
		return BuilderStorage{}, err
	}
	layout, err := newResourceID()
	if err != nil {
		return BuilderStorage{}, err
	}
	now := time.Now().UTC()
	b := BuilderStorage{Image: image, ID: id, ActorUID: actor, Request: q, StoreID: store.ID, LayoutID: layout, Filesystems: []BuilderFilesystem{}, Stage: "preparing", RecipeSHA256: builderStorageRecipeSHA(), CreatedAt: now, UpdatedAt: now}
	for i := range len(q.Data) + 1 {
		volume, err := newResourceID()
		if err != nil {
			return b, err
		}
		b.VolumeIDs = append(b.VolumeIDs, volume)
		if i > 0 {
			filesystem, err := newResourceID()
			if err != nil {
				return b, err
			}
			d := q.Data[i-1]
			b.Filesystems = append(b.Filesystems, BuilderFilesystem{VolumeID: volume, Key: d.Key, Bytes: d.CapacityBytes, UUID: filesystem, Target: builderStorageRoles[d.Key]})
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return b, err
	}
	defer func() { _ = tx.Rollback() }()
	defined, err := r.defineMachineTx(ctx, tx, DefineMachineRequest{RequestID: b.ID, Spec: builderStorageSpec(q)}, actor)
	if err != nil {
		return b, err
	}
	b.Machine = defined.Machine
	if validateBuilderStorage(b) != nil {
		return b, ErrBuilderStorage
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return b, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO builder_storage(id,machine_id,store_id,layout_id,actor_uid,request_id,request_sha,stage,record) VALUES(?,?,?,?,?,?,?,'preparing',?)", b.ID, b.Machine.ID, b.StoreID, b.LayoutID, actor, q.RequestID, builderRequestSHA(q), raw); err != nil {
		return b, err
	}
	for i, volume := range b.VolumeIDs {
		key, uuid, bytes := "", "", int64(q.Spec.DiskGiB)<<30
		if i > 0 {
			f := b.Filesystems[i-1]
			key, uuid, bytes = f.Key, f.UUID, f.Bytes
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO builder_storage_members(builder_id,position,volume_id,volume_key,capacity_bytes,filesystem_uuid) VALUES(?,?,?,?,?,?)", b.ID, i, volume, key, bytes, uuid); err != nil {
			return b, err
		}
	}
	return b, tx.Commit()
}

func (r *Registry) allocateBuilderStorage(ctx context.Context, b BuilderStorage) (BuilderStorage, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if b.Stage != "preparing" {
		return b, nil
	}
	if err := r.preparationBusy(ctx, b.Machine.ID); err != nil {
		return b, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.ID != b.StoreID || store.Stage != "ready" {
		return b, errors.Join(ErrBuilderStorage, err)
	}
	root, err := r.prepareRootDiskIDLocked(ctx, b.Machine.ID, b.ActorUID, b.VolumeIDs[0])
	if err != nil {
		return b, err
	}
	b.Root = &root
	if err := r.saveBuilderStorage(ctx, b); err != nil {
		return b, err
	}
	for i, f := range b.Filesystems {
		data, err := r.reserveCloneDataVolume(ctx, b.Machine, *store, DataVolumeRequest{RequestID: f.VolumeID, Key: f.Key, CapacityBytes: f.Bytes}, b.ActorUID, f.VolumeID, VolumeCloneOrigin{})
		if err != nil {
			return b, err
		}
		data, err = r.prepareDataVolumeLocked(ctx, *store, data)
		if err != nil {
			return b, err
		}
		if len(b.Data) == i {
			b.Data = append(b.Data, data)
		} else {
			b.Data[i] = data
		}
		if err := r.saveBuilderStorage(ctx, b); err != nil {
			return b, err
		}
	}
	if err := r.inspectSelectedStorage(ctx, *store, b.storage(), b.Data); err != nil {
		return b, err
	}
	layout, err := r.storageLayout(ctx, b.LayoutID)
	if errors.Is(err, sql.ErrNoRows) {
		layout = StorageLayout{ID: b.LayoutID, MachineID: b.Machine.ID, ActorUID: b.ActorUID, RequestID: b.ID, Storage: b.storage(), PublishedAt: time.Now().UTC()}
		err = r.commitStorageLayout(ctx, layout)
	}
	if err != nil {
		return b, err
	}
	b.Layout, b.Stage, b.UpdatedAt, b.ErrorCode = &layout, "initializing", time.Now().UTC(), ""
	return b, r.saveBuilderStorage(ctx, b)
}
