package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

var ErrStorageLayout = errors.New("storage layout is incomplete, differs from its owned volumes or conflicts with the expected head")

const storageLayoutColumns = "id,machine_id,previous_layout_id,actor_uid,request_id,record"

type StorageLayoutRequest struct {
	RequestID        string   `json:"request_id" yaml:"request_id"`
	ExpectedLayoutID string   `json:"expected_layout_id" yaml:"expected_layout_id"`
	DataVolumeIDs    []string `json:"data_volume_ids" yaml:"data_volume_ids"`
}

// StorageLayout freezes device identity and order, not disk contents. Publishing
// a selection does not attach it or certify a resumable disk/RAM generation.
type StorageLayout struct {
	ID               string            `json:"id" yaml:"id"`
	MachineID        string            `json:"machine_id" yaml:"machine_id"`
	PreviousLayoutID string            `json:"previous_layout_id,omitempty" yaml:"previous_layout_id,omitempty"`
	ActorUID         uint32            `json:"actor_uid" yaml:"actor_uid"`
	RequestID        string            `json:"request_id" yaml:"request_id"`
	Storage          PersistentStorage `json:"storage" yaml:"storage"`
	PublishedAt      time.Time         `json:"published_at" yaml:"published_at"`
}

type StorageLayoutHead struct {
	MachineID string         `json:"machine_id" yaml:"machine_id"`
	Layout    *StorageLayout `json:"layout,omitempty" yaml:"layout,omitempty"`
}

func validateStorageLayoutRequest(q StorageLayoutRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || q.ExpectedLayoutID != "" && !importIDPattern.MatchString(q.ExpectedLayoutID) || len(q.DataVolumeIDs) > maxStagedDataVolumes {
		return ErrStorageLayout
	}
	seen := map[string]bool{}
	for _, id := range q.DataVolumeIDs {
		if !importIDPattern.MatchString(id) || seen[id] {
			return ErrStorageLayout
		}
		seen[id] = true
	}
	return nil
}

func validateStorageLayout(p StorageLayout) error {
	if !importIDPattern.MatchString(p.ID) || !importIDPattern.MatchString(p.MachineID) || !importIDPattern.MatchString(p.RequestID) || p.PreviousLayoutID != "" && (!importIDPattern.MatchString(p.PreviousLayoutID) || p.PreviousLayoutID == p.ID) || p.PublishedAt.IsZero() || p.Storage.MachineID != p.MachineID || p.Storage.Layout != 2 || validateStorageFootprint(p.Storage) != nil {
		return ErrStorageLayout
	}
	return nil
}

func scanStorageLayout(row interface{ Scan(...any) error }) (StorageLayout, error) {
	var p StorageLayout
	var id, machine, request string
	var previous sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &machine, &previous, &actor, &request, &raw); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || validateStorageLayout(p) != nil || p.ID != id || p.MachineID != machine || p.PreviousLayoutID != previous.String || p.ActorUID != actor || p.RequestID != request {
		return StorageLayout{}, ErrStorageLayout
	}
	return p, nil
}

func (r *Registry) storageLayout(ctx context.Context, id string) (StorageLayout, error) {
	p, err := scanStorageLayout(r.db.QueryRowContext(ctx, "SELECT "+storageLayoutColumns+" FROM storage_layouts WHERE id=?", id))
	if err != nil {
		return p, err
	}
	if err := r.checkStorageLayoutMembers(ctx, p); err != nil {
		return StorageLayout{}, err
	}
	return p, nil
}

func (r *Registry) checkStorageLayoutMembers(ctx context.Context, p StorageLayout) error {
	rows, err := r.db.QueryContext(ctx, "SELECT position,root_id,data_id,store_id,guid,capacity_bytes,volume_key FROM storage_layout_members WHERE layout_id=? AND machine_id=? ORDER BY position", p.ID, p.MachineID)
	if err != nil {
		return err
	}
	var members []PersistentVolume
	for rows.Next() {
		var position int
		var root, data sql.NullString
		var v PersistentVolume
		if err := rows.Scan(&position, &root, &data, &v.StoreID, &v.GUID, &v.Bytes, &v.Key); err != nil {
			_ = rows.Close()
			return err
		}
		if position != len(members) || position == 0 && (!root.Valid || data.Valid) || position > 0 && (root.Valid || !data.Valid) {
			_ = rows.Close()
			return ErrStorageLayout
		}
		v.ID, v.Role = root.String, "root"
		if data.Valid {
			v.ID, v.Role = data.String, "data"
		}
		members = append(members, v)
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil || !reflect.DeepEqual(members, p.Storage.Volumes) {
		return errors.Join(ErrStorageLayout, err)
	}
	if _, err := r.Machine(ctx, p.MachineID); err != nil {
		return err
	}
	root, err := r.rootDisk(ctx, p.MachineID)
	first := members[0]
	if err != nil || root == nil || root.ID != first.ID || root.GUID != first.GUID || root.StoreID != first.StoreID {
		return errors.Join(ErrStorageLayout, err)
	}
	for _, v := range members[1:] {
		current, err := scanDataVolume(r.db.QueryRowContext(ctx, "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE id=? AND machine_id=?", v.ID, p.MachineID))
		if err != nil || current.Stage != "ready" || current.GUID != v.GUID || current.StoreID != v.StoreID || current.Key != v.Key {
			return errors.Join(ErrStorageLayout, err)
		}
	}
	return nil
}

func (r *Registry) StorageLayouts(ctx context.Context) ([]StorageLayout, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM storage_layouts ORDER BY id")
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	items := []StorageLayout{}
	for _, id := range ids {
		p, err := r.storageLayout(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, nil
}

func (r *Registry) StorageHead(ctx context.Context, machine string) (StorageLayoutHead, error) {
	head := StorageLayoutHead{MachineID: machine}
	if _, err := r.Machine(ctx, machine); err != nil {
		return head, err
	}
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT layout_id FROM machine_storage_heads WHERE machine_id=?", machine).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return head, nil
	}
	if err != nil {
		return head, err
	}
	p, err := r.storageLayout(ctx, id)
	if err != nil || p.MachineID != machine {
		return head, errors.Join(ErrStorageLayout, err)
	}
	head.Layout = &p
	return head, nil
}
