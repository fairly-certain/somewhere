package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

func matchesStorageLayoutRequest(p StorageLayout, machine string, q StorageLayoutRequest) bool {
	if p.MachineID != machine || p.RequestID != q.RequestID || p.PreviousLayoutID != q.ExpectedLayoutID || len(p.Storage.Volumes) != len(q.DataVolumeIDs)+1 {
		return false
	}
	for i, id := range q.DataVolumeIDs {
		if p.Storage.Volumes[i+1].ID != id {
			return false
		}
	}
	return true
}

func (r *Registry) previousStorageLayout(ctx context.Context, machine string, q StorageLayoutRequest, actor uint32) (StorageLayout, error) {
	var id string
	if err := r.db.QueryRowContext(ctx, "SELECT id FROM storage_layouts WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id); err != nil {
		return StorageLayout{}, err
	}
	p, err := r.storageLayout(ctx, id)
	if err != nil || !matchesStorageLayoutRequest(p, machine, q) {
		return StorageLayout{}, errors.Join(ErrStorageLayout, err)
	}
	return p, nil
}

func (r *Registry) selectStorageLayout(ctx context.Context, machine string, root RootDisk, q StorageLayoutRequest) (PersistentStorage, []DataVolume, error) {
	items, err := r.dataVolumes(ctx, machine)
	if err != nil || len(items) != len(q.DataVolumeIDs) {
		return PersistentStorage{}, nil, errors.Join(ErrStorageLayout, err)
	}
	byID := make(map[string]DataVolume, len(items))
	for _, v := range items {
		if v.Stage != "ready" || v.ErrorCode != "" || v.StoreID != root.StoreID {
			return PersistentStorage{}, nil, ErrStorageLayout
		}
		byID[v.ID] = v
	}
	storage := rootStorage(root)
	storage.Layout = 2
	ordered := make([]DataVolume, 0, len(items))
	for _, id := range q.DataVolumeIDs {
		v, ok := byID[id]
		if !ok {
			return PersistentStorage{}, nil, ErrStorageLayout
		}
		storage.Volumes = append(storage.Volumes, PersistentVolume{ID: v.ID, Role: "data", Key: v.Key, StoreID: v.StoreID, GUID: v.GUID, Bytes: v.CapacityBytes})
		ordered = append(ordered, v)
	}
	return storage, ordered, validateStorageFootprint(storage)
}

func (r *Registry) commitStorageLayout(ctx context.Context, p StorageLayout) error {
	if err := validateStorageLayout(p); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO storage_layouts(id,machine_id,previous_layout_id,actor_uid,request_id,record) VALUES(?,?,?,?,?,?)", p.ID, p.MachineID, sql.NullString{String: p.PreviousLayoutID, Valid: p.PreviousLayoutID != ""}, p.ActorUID, p.RequestID, raw); err != nil {
		return err
	}
	for position, v := range p.Storage.Volumes {
		var root, data any
		if position == 0 {
			root = v.ID
		} else {
			data = v.ID
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO storage_layout_members(layout_id,machine_id,position,root_id,data_id,store_id,guid,capacity_bytes,volume_key) VALUES(?,?,?,?,?,?,?,?,?)", p.ID, p.MachineID, position, root, data, v.StoreID, v.GUID, v.Bytes, v.Key); err != nil {
			return err
		}
	}
	if p.PreviousLayoutID == "" {
		if _, err := tx.ExecContext(ctx, "INSERT INTO machine_storage_heads(machine_id,layout_id) VALUES(?,?)", p.MachineID, p.ID); err != nil {
			return err
		}
	} else {
		result, err := tx.ExecContext(ctx, "UPDATE machine_storage_heads SET layout_id=? WHERE machine_id=? AND layout_id=?", p.ID, p.MachineID, p.PreviousLayoutID)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (r *Registry) PublishStorageLayout(ctx context.Context, machine string, q StorageLayoutRequest, actor uint32) (StorageLayout, error) {
	if !importIDPattern.MatchString(machine) || validateStorageLayoutRequest(q) != nil {
		return StorageLayout{}, ErrStorageLayout
	}
	p, err := r.previousStorageLayout(ctx, machine, q, actor)
	if !errors.Is(err, sql.ErrNoRows) {
		return p, err
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	p, err = r.previousStorageLayout(ctx, machine, q, actor)
	if !errors.Is(err, sql.ErrNoRows) {
		return p, err
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || head.Layout == nil && q.ExpectedLayoutID != "" || head.Layout != nil && head.Layout.ID != q.ExpectedLayoutID {
		return StorageLayout{}, errors.Join(ErrStorageLayout, err)
	}
	_, store, root, err := r.stoppedStorageInputs(ctx, machine, "", "")
	if err != nil {
		return StorageLayout{}, errors.Join(ErrStorageLayout, err)
	}
	storage, ordered, err := r.selectStorageLayout(ctx, machine, root, q)
	if err != nil {
		return StorageLayout{}, err
	}
	if err := r.inspectSelectedStorage(ctx, store, storage, ordered); err != nil {
		return StorageLayout{}, err
	}
	id, err := newResourceID()
	if err != nil {
		return StorageLayout{}, err
	}
	p = StorageLayout{ID: id, MachineID: machine, PreviousLayoutID: q.ExpectedLayoutID, ActorUID: actor, RequestID: q.RequestID, Storage: storage, PublishedAt: time.Now().UTC()}
	if err := r.commitStorageLayout(ctx, p); err != nil {
		return StorageLayout{}, errors.Join(ErrStorageLayout, err)
	}
	return p, nil
}
