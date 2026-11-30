package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

func planPortableRestoreStorage(p *PortableRestore) error {
	if p.Archive.Manifest.Schema == 1 {
		return nil
	}
	id, err := newResourceID()
	if err != nil {
		return err
	}
	p.LayoutID = id
	for _, source := range p.sourceVolumes() {
		id, err := newResourceID()
		if err != nil {
			return err
		}
		p.Volumes = append(p.Volumes, PortableRestoreVolume{SourceID: source.ID, DestinationID: id})
	}
	return nil
}

func insertPortableRestoreVolumes(ctx context.Context, tx *sql.Tx, p PortableRestore) error {
	for i, v := range p.Volumes {
		key := p.Archive.Manifest.Storage.Attachments[i].Key
		if _, err := tx.ExecContext(ctx, "INSERT INTO portable_restore_volumes(restore_id,machine_id,position,source_id,destination_id,capacity_bytes,volume_key) VALUES(?,?,?,?,?,?,?)", p.ID, p.Machine.ID, i, v.SourceID, v.DestinationID, p.sourceVolumes()[i].Bytes, key); err != nil {
			return err
		}
	}
	return nil
}

func (p PortableRestore) volumeBinding(i int) (any, any, any, any) {
	v := p.Volumes[i]
	var root, data, guid, sha any
	if i == 0 && p.Root != nil {
		root, guid = p.Root.ID, p.Root.GUID
	}
	if i > 0 && v.Data != nil {
		data, guid = v.Data.ID, v.Data.GUID
	}
	if v.Copy.SHA256 != "" {
		sha = v.Copy.SHA256
	}
	return root, data, guid, sha
}

func savePortableRestoreVolumes(ctx context.Context, tx *sql.Tx, p PortableRestore) error {
	for i, v := range p.Volumes {
		root, data, guid, sha := p.volumeBinding(i)
		result, err := tx.ExecContext(ctx, `UPDATE portable_restore_volumes SET root_id=?,data_id=?,destination_guid=?,copy_sha256=?
WHERE restore_id=? AND machine_id=? AND position=? AND source_id=? AND destination_id=? AND capacity_bytes=? AND volume_key=?
AND (root_id IS NULL OR root_id=?) AND (data_id IS NULL OR data_id=?) AND (destination_guid IS NULL OR destination_guid=?) AND (copy_sha256 IS NULL OR copy_sha256=?)`, root, data, guid, sha, p.ID, p.Machine.ID, i, v.SourceID, v.DestinationID, p.sourceVolumes()[i].Bytes, p.Archive.Manifest.Storage.Attachments[i].Key, root, data, guid, sha)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	return nil
}

func (r *Registry) checkPortableRestoreMembers(ctx context.Context, p PortableRestore) error {
	rows, err := r.db.QueryContext(ctx, "SELECT machine_id,position,source_id,destination_id,capacity_bytes,volume_key,root_id,data_id,destination_guid,copy_sha256 FROM portable_restore_volumes WHERE restore_id=? ORDER BY position", p.ID)
	if err != nil {
		return err
	}
	count := 0
	for rows.Next() {
		var machine, source, dest, key string
		var position int
		var capacity int64
		var root, data, guid, sha sql.NullString
		if err := rows.Scan(&machine, &position, &source, &dest, &capacity, &key, &root, &data, &guid, &sha); err != nil {
			_ = rows.Close()
			return err
		}
		if count >= len(p.Volumes) || p.Machine == nil || machine != p.Machine.ID || position != count {
			_ = rows.Close()
			return ErrPortableRestore
		}
		v := p.Volumes[count]
		a, b, c, d := p.volumeBinding(count)
		matches := func(value sql.NullString, want any) bool {
			if want == nil {
				return !value.Valid
			}
			return value.Valid && value.String == want
		}
		if source != v.SourceID || dest != v.DestinationID || capacity != p.sourceVolumes()[count].Bytes || key != p.Archive.Manifest.Storage.Attachments[count].Key || !matches(root, a) || !matches(data, b) || !matches(guid, c) || !matches(sha, d) {
			_ = rows.Close()
			return ErrPortableRestore
		}
		count++
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil || count != len(p.Volumes) {
		return portableRestoreError(err)
	}
	for _, v := range p.Volumes {
		if v.Data != nil {
			current, err := scanDataVolume(r.db.QueryRowContext(ctx, "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=? AND machine_id=?", v.DestinationID, p.Machine.ID))
			if err != nil || current != *v.Data {
				return portableRestoreError(err)
			}
		}
	}
	if p.Root != nil {
		current, err := r.rootDisk(ctx, p.Machine.ID)
		if err != nil || current == nil || *current != *p.Root {
			return portableRestoreError(err)
		}
	}
	if p.Layout != nil {
		current, err := r.storageLayout(ctx, p.Layout.ID)
		if err != nil || !reflect.DeepEqual(current, *p.Layout) {
			return portableRestoreError(err)
		}
	}
	return nil
}

// Recovery after publication but before its acknowledgement reuses the exact
// reserved layout. It cannot rewind a later storage head.
func (r *Registry) publishPortableRestoreLayout(ctx context.Context, p *PortableRestore) error {
	if validatePortableRestore(*p) != nil || p.Stage != "copying" || !p.copiedAllVolumes() {
		return ErrPortableRestore
	}
	head, err := r.StorageHead(ctx, p.Machine.ID)
	if err != nil {
		return err
	}
	if head.Layout != nil {
		if head.Layout.ID != p.LayoutID || head.Layout.RequestID != p.ID || !reflect.DeepEqual(head.Layout.Storage, p.destinationStorage()) {
			return ErrPortableRestore
		}
		p.Layout = head.Layout
		return nil
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return portableRestoreError(err)
	}
	storage := p.destinationStorage()
	var data []DataVolume
	for _, v := range p.Volumes[1:] {
		data = append(data, *v.Data)
	}
	if err := r.inspectSelectedStorage(ctx, *store, storage, data); err != nil {
		return err
	}
	layout := StorageLayout{ID: p.LayoutID, MachineID: p.Machine.ID, ActorUID: p.ActorUID, RequestID: p.ID, Storage: storage, PublishedAt: time.Now().UTC()}
	if err := r.commitStorageLayout(ctx, layout); err != nil {
		return err
	}
	p.Layout = &layout
	return nil
}

func portableRestoreRecord(p PortableRestore) ([]byte, error) {
	if validatePortableRestore(p) != nil {
		return nil, ErrPortableRestore
	}
	return json.Marshal(p)
}
