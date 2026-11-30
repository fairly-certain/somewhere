package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"time"
)

func (r *Registry) preparePortableData(ctx context.Context, p PortableRestore, i int) (DataVolume, error) {
	if validatePortableRestore(p) != nil || p.Machine == nil || p.Root == nil || i < 1 || i >= len(p.Volumes) {
		return DataVolume{}, ErrPortableRestore
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != p.Root.StoreID {
		return DataVolume{}, portableRestoreError(err)
	}
	plan := p.Volumes[i]
	source := p.sourceVolumes()[i]
	key := p.Archive.Manifest.Storage.Attachments[i].Key
	v, err := scanDataVolume(r.db.QueryRowContext(ctx, "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=?", plan.DestinationID))
	if errors.Is(err, sql.ErrNoRows) {
		now := time.Now().UTC()
		v = DataVolume{ID: plan.DestinationID, MachineID: p.Machine.ID, StoreID: store.ID, Key: key, CapacityBytes: source.Bytes, ActorUID: p.ActorUID, RequestID: plan.DestinationID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
		raw, encodeErr := json.Marshal(v)
		if encodeErr != nil {
			return v, encodeErr
		}
		_, err = r.db.ExecContext(ctx, "INSERT INTO data_volumes(id,machine_id,store_id,volume_key,capacity_bytes,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?,'planned',?)", v.ID, v.MachineID, v.StoreID, v.Key, v.CapacityBytes, v.ActorUID, v.RequestID, raw)
	}
	if err != nil || v.ID != plan.DestinationID || v.MachineID != p.Machine.ID || v.StoreID != p.Root.StoreID || v.Key != key || v.CapacityBytes != source.Bytes || v.ActorUID != p.ActorUID || v.RequestID != v.ID || v.CapacityBytes > int64(store.Request.CapacityGiB)<<30 {
		return v, portableRestoreError(err)
	}
	return r.prepareDataVolumeLocked(ctx, *store, v)
}

func (r *Registry) copyPortableRestoreVolumes(ctx context.Context, p *PortableRestore, stage *os.Root) error {
	if err := r.checkPortableRelation(ctx, *p); err != nil {
		return err
	}
	r.launchMu.Lock()
	err := r.restoreInactive(ctx, p.Machine.ID)
	r.launchMu.Unlock()
	if err != nil {
		return err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return portableRestoreError(err)
	}
	origin, err := r.inspectRootLineage(ctx, *p.Machine, *store, *p.Root)
	if err != nil {
		return err
	}
	source, err := exportDirectory(stage, "source")
	if err != nil {
		return err
	}
	defer func() { _ = source.Close() }()
	for i := range p.sourceVolumes() {
		if p.Archive.Manifest.Schema == 2 && p.volumeCopy(i).Bytes != 0 {
			continue
		}
		member := p.sourceMember(i)
		if err := fileExportMember(ctx, source, member); err != nil {
			return err
		}
		f, err := exportFile(source, member.Name, os.O_RDONLY, false)
		if err != nil {
			return err
		}
		var copied RootCopyEvidence
		var copyErr error
		if i == 0 {
			copied, copyErr = r.diskHost.CopyPortableRoot(ctx, *store, origin, *p.Root, f, member.SHA256)
		} else {
			copied, copyErr = r.diskHost.CopyPortableData(ctx, *store, *p.Volumes[i].Data, f, member.SHA256)
		}
		if err := errors.Join(copyErr, f.Close()); err != nil {
			return err
		}
		if copied.Bytes != member.Bytes || copied.SHA256 != member.SHA256 {
			return ErrPortableRestore
		}
		if p.Archive.Manifest.Schema == 1 {
			p.Copy = copied
		} else {
			p.Volumes[i].Copy = copied
		}
		p.UpdatedAt = time.Now().UTC()
		if err := r.savePortableRestore(ctx, *p); err != nil {
			return err
		}
	}
	if p.Archive.Manifest.Schema == 2 {
		if err := r.publishPortableRestoreLayout(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

func (r *Registry) portableRestoreStorageAdmission(ctx context.Context, p PortableRestore) error {
	if !p.copiedAllVolumes() {
		return ErrPortableRestore
	}
	if p.Archive.Manifest.Schema == 1 {
		return nil
	}
	if p.Layout == nil {
		return ErrPortableRestore
	}
	head, err := r.StorageHead(ctx, p.Machine.ID)
	if err != nil || head.Layout == nil || head.Layout.ID != p.LayoutID {
		return portableRestoreError(err)
	}
	return r.reviewSelectedStorage(ctx, *p.Root, p.Layout)
}
