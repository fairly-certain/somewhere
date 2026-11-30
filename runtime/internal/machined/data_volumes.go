package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"
)

var ErrDataVolume = errors.New("data volume requires inspection or an unchanged preparation retry; staged volumes cannot yet be attached")

const maxStagedDataVolumes = 15

const dataVolumeColumns = "id,machine_id,store_id,volume_key,capacity_bytes,actor_uid,request_id,stage,record"

// DataVolume is an owned, unformatted allocation. Ready means that allocation
// was inspected, not that a filesystem or guest attachment has been prepared.
type DataVolume struct {
	CloneSource   VolumeCloneOrigin `json:"clone_source,omitzero" yaml:"clone_source,omitempty"`
	ID            string            `json:"id" yaml:"id"`
	MachineID     string            `json:"machine_id" yaml:"machine_id"`
	StoreID       string            `json:"store_id" yaml:"store_id"`
	Key           string            `json:"key" yaml:"key"`
	CapacityBytes int64             `json:"capacity_bytes" yaml:"capacity_bytes"`
	GUID          string            `json:"guid,omitempty" yaml:"guid,omitempty"`
	Stage         string            `json:"stage" yaml:"stage"`
	ActorUID      uint32            `json:"actor_uid" yaml:"actor_uid"`
	RequestID     string            `json:"request_id" yaml:"request_id"`
	CreatedAt     time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at" yaml:"updated_at"`
	ErrorCode     string            `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type DataVolumeRequest struct {
	RequestID     string `json:"request_id" yaml:"request_id"`
	Key           string `json:"key" yaml:"key"`
	CapacityBytes int64  `json:"capacity_bytes" yaml:"capacity_bytes"`
}

func validateDataVolumeRequest(q DataVolumeRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || !machineNamePattern.MatchString(q.Key) || q.Key == "root" || q.CapacityBytes < 16384 || q.CapacityBytes%16384 != 0 || q.CapacityBytes > 65536<<30 {
		return ErrDataVolume
	}
	return nil
}

func validateDataVolume(v DataVolume) error {
	if validateCloneOrigin(v.CloneSource) != nil || v.CloneSource != (VolumeCloneOrigin{}) && (v.CloneSource.Position == 0 || v.CloneSource.Bytes != v.CapacityBytes) || validateDataVolumeRequest(DataVolumeRequest{RequestID: v.RequestID, Key: v.Key, CapacityBytes: v.CapacityBytes}) != nil || !importIDPattern.MatchString(v.ID) || !importIDPattern.MatchString(v.MachineID) || !importIDPattern.MatchString(v.StoreID) || v.CreatedAt.IsZero() || v.UpdatedAt.Before(v.CreatedAt) || v.Stage != "planned" && v.Stage != "ready" || v.ErrorCode != "" && v.ErrorCode != "data-volume-incomplete" || v.Stage == "planned" && v.GUID != "" || v.Stage == "ready" && (!validDiskGUID(v.GUID) || v.ErrorCode != "") {
		return ErrDataVolume
	}
	return nil
}

func validateMachineDataVolumes(machine string, root *RootDisk, volumes []DataVolume) error {
	if len(volumes) > maxStagedDataVolumes {
		return ErrDataVolume
	}
	for i, v := range volumes {
		if validateDataVolume(v) != nil || root == nil || root.Stage != "ready" || v.ID == root.ID || v.MachineID != machine || v.StoreID != root.StoreID || i > 0 && volumes[i-1].ID >= v.ID {
			return ErrDataVolume
		}
	}
	return nil
}

func scanDataVolume(row interface{ Scan(...any) error }) (DataVolume, error) {
	var v DataVolume
	var id, machine, store, key, request, stage string
	var capacity int64
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &machine, &store, &key, &capacity, &actor, &request, &stage, &raw); err != nil {
		return v, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateDataVolume(v) != nil || v.ID != id || v.MachineID != machine || v.StoreID != store || v.Key != key || v.CapacityBytes != capacity || v.ActorUID != actor || v.RequestID != request || v.Stage != stage {
		return DataVolume{}, ErrDataVolume
	}
	return v, nil
}

func (r *Registry) dataVolumes(ctx context.Context, machine string) ([]DataVolume, error) {
	query := "SELECT " + dataVolumeColumns + " FROM data_volumes"
	var args []any
	if machine != "" {
		query += " WHERE machine_id=?"
		args = append(args, machine)
	}
	rows, err := r.db.QueryContext(ctx, query+" ORDER BY id", args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var items []DataVolume
	for rows.Next() {
		v, err := scanDataVolume(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	return items, rows.Err()
}

func (r *Registry) DataVolumes(ctx context.Context) ([]DataVolume, error) {
	items, err := r.dataVolumes(ctx, "")
	if err == nil && items == nil {
		items = []DataVolume{}
	}
	return items, err
}

// Until complete layouts own every attachment, a staged allocation excludes
// boot and complete storage accounting. It remains available to destruction.
func (r *Registry) stagedDataVolumes(ctx context.Context, machine string) error {
	items, err := r.dataVolumes(ctx, machine)
	if err != nil || len(items) != 0 {
		return errors.Join(ErrDataVolume, err)
	}
	return nil
}

func (r *Registry) saveDataVolume(ctx context.Context, v DataVolume) error {
	if err := validateDataVolume(v); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE data_volumes SET stage=?,record=? WHERE id=?", v.Stage, raw, v.ID)
	return diskJournalResult(result, err)
}

func (r *Registry) reserveDataVolume(ctx context.Context, machine Machine, store StoragePool, q DataVolumeRequest, actor uint32) (DataVolume, error) {
	return r.reserveCloneDataVolume(ctx, machine, store, q, actor, "", VolumeCloneOrigin{})
}
func (r *Registry) reserveCloneDataVolume(ctx context.Context, machine Machine, store StoragePool, q DataVolumeRequest, actor uint32, expectedID string, origin VolumeCloneOrigin) (DataVolume, error) {
	if validateDataVolumeRequest(q) != nil || validateCloneOrigin(origin) != nil || expectedID != "" && !importIDPattern.MatchString(expectedID) {
		return DataVolume{}, ErrDataVolume
	}

	v, err := scanDataVolume(r.db.QueryRowContext(ctx, "SELECT "+dataVolumeColumns+" FROM data_volumes WHERE actor_uid=? AND request_id=?", actor, q.RequestID))
	if err == nil {
		if v.MachineID != machine.ID || v.StoreID != store.ID || v.Key != q.Key || v.CapacityBytes != q.CapacityBytes || v.CloneSource != origin || expectedID != "" && v.ID != expectedID {
			return v, ErrDataVolume
		}
		return v, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return v, err
	}
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM data_volumes WHERE machine_id=?", machine.ID).Scan(&count); err != nil || count >= maxStagedDataVolumes {
		return v, errors.Join(ErrDataVolume, err)
	}
	id := expectedID
	err = nil
	if id == "" {
		id, err = newResourceID()
	}
	if err != nil {
		return v, err
	}
	now := time.Now().UTC()
	v = DataVolume{CloneSource: origin, ID: id, MachineID: machine.ID, StoreID: store.ID, Key: q.Key, CapacityBytes: q.CapacityBytes, ActorUID: actor, RequestID: q.RequestID, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(v)
	if err != nil {
		return v, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO data_volumes(id,machine_id,store_id,volume_key,capacity_bytes,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?,'planned',?)", id, machine.ID, store.ID, q.Key, q.CapacityBytes, actor, q.RequestID, raw)
	return v, err
}

func (r *Registry) dataVolumeIntent(ctx context.Context, machineID string, q DataVolumeRequest, actor uint32) (DataVolume, StoragePool, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	machine, store, _, err := r.stoppedStorageInputs(ctx, machineID, "", "")
	if err != nil || q.CapacityBytes > int64(store.Request.CapacityGiB)<<30 {
		return DataVolume{}, StoragePool{}, errors.Join(ErrDataVolume, err)
	}
	v, err := r.reserveDataVolume(ctx, machine, store, q, actor)
	return v, store, err
}

func (r *Registry) PrepareDataVolume(ctx context.Context, machineID string, q DataVolumeRequest, actor uint32) (DataVolume, error) {
	if !importIDPattern.MatchString(machineID) || validateDataVolumeRequest(q) != nil {
		return DataVolume{}, ErrDataVolume
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	v, store, err := r.dataVolumeIntent(ctx, machineID, q, actor)
	if err != nil {
		return v, err
	}
	return r.prepareDataVolumeLocked(ctx, store, v)
}

func (r *Registry) prepareDataVolumeLocked(ctx context.Context, store StoragePool, v DataVolume) (DataVolume, error) {
	var err error
	fail := func(cause error) (DataVolume, error) {
		if v.Stage == "ready" {
			return v, errors.Join(ErrDataVolume, cause)
		}
		v.ErrorCode, v.UpdatedAt = "data-volume-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return v, errors.Join(ErrDataVolume, cause, r.saveDataVolume(cleanup, v))
	}
	var observed diskVolume
	if v.Stage == "planned" {
		observed, err = r.diskHost.PrepareDataVolume(ctx, store, v)
	} else {
		observed, err = r.diskHost.InspectDataVolume(ctx, store, v)
	}
	if err != nil || observed.Bytes != v.CapacityBytes || !validDiskGUID(observed.GUID) || observed.Readonly || observed.OriginGUID != v.CloneSource.originGUID() || v.GUID != "" && observed.GUID != v.GUID {
		return fail(errors.Join(ErrDataVolume, err))
	}
	if v.Stage != "ready" || v.ErrorCode != "" {
		v.Stage, v.GUID, v.ErrorCode, v.UpdatedAt = "ready", observed.GUID, "", time.Now().UTC()
		if err := r.saveDataVolume(ctx, v); err != nil {
			return v, err
		}
	}
	return v, nil
}
