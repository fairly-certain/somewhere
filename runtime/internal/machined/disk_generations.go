package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"time"
)

var ErrDiskGeneration = errors.New("complete disk generation is retained; retry its unchanged request or inspect storage")

const diskGenerationColumns = "id,machine_id,layout_id,actor_uid,request_id,stage,record,owner_suspension_id,owner_seal_id"

// DiskGeneration is a complete stopped disk set. It is not RAM state or a
// portable backup. Snapshot order is the immutable layout's attachment order.
type DiskGeneration struct {
	SealID       string             `json:"seal_id,omitempty" yaml:"seal_id,omitempty"`
	SuspensionID string             `json:"suspension_id,omitempty" yaml:"suspension_id,omitempty"`
	ID           string             `json:"id" yaml:"id"`
	Machine      Machine            `json:"machine" yaml:"machine"`
	Layout       StorageLayout      `json:"layout" yaml:"layout"`
	ActorUID     uint32             `json:"actor_uid" yaml:"actor_uid"`
	RequestID    string             `json:"request_id" yaml:"request_id"`
	Stage        string             `json:"stage" yaml:"stage"`
	Snapshots    []VolumeCheckpoint `json:"snapshots" yaml:"snapshots"`
	ErrorCode    string             `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt    time.Time          `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at" yaml:"updated_at"`
}
type VolumeCheckpoint struct {
	ID   string `json:"id" yaml:"id"`
	GUID string `json:"guid,omitempty" yaml:"guid,omitempty"`
}
type DiskGenerationRequest struct {
	RequestID string `json:"request_id" yaml:"request_id"`
	LayoutID  string `json:"layout_id" yaml:"layout_id"`
}

func validateDiskGenerationRequest(q DiskGenerationRequest) error {
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.LayoutID) {
		return ErrDiskGeneration
	}
	return nil
}
func validateDiskGeneration(p DiskGeneration) error {
	if p.SuspensionID != "" && !importIDPattern.MatchString(p.SuspensionID) || p.SealID != "" && (!importIDPattern.MatchString(p.SealID) || p.SuspensionID != "") {
		return ErrDiskGeneration
	}
	if !importIDPattern.MatchString(p.ID) || validateDiskGenerationRequest(DiskGenerationRequest{p.RequestID, p.Layout.ID}) != nil || validateStorageLayout(p.Layout) != nil || p.Machine.ID != p.Layout.MachineID || !diskGenerationPurposeEligible(p) || p.Layout.Storage.Volumes[0].Bytes != int64(p.Machine.Spec.DiskGiB)<<30 || p.Stage != "planned" && p.Stage != "ready" || p.CreatedAt.IsZero() || p.UpdatedAt.Before(p.CreatedAt) || p.ErrorCode != "" && p.ErrorCode != "disk-generation-incomplete" || p.Stage == "ready" && p.ErrorCode != "" || len(p.Snapshots) != len(p.Layout.Storage.Volumes) {
		return ErrDiskGeneration
	}
	ids, guids := map[string]bool{}, map[string]bool{}
	for _, v := range p.Layout.Storage.Volumes {
		ids[v.ID] = true
		guids[v.GUID] = true
	}
	ids[p.Layout.ID] = true
	for _, s := range p.Snapshots {
		if !importIDPattern.MatchString(s.ID) || ids[s.ID] || s.ID == p.ID || s.GUID != "" && (!validDiskGUID(s.GUID) || guids[s.GUID]) || p.Stage == "ready" && s.GUID == "" {
			return ErrDiskGeneration
		}
		ids[s.ID] = true
		if s.GUID != "" {
			guids[s.GUID] = true
		}
	}
	return nil
}
func (r *Registry) diskGeneration(ctx context.Context, id string) (DiskGeneration, error) {
	read, _ := ctx.Value(retainedPreparationKey{}).(*retainedPreparationRead)
	if read != nil && read.registry == r {
		if item, found := read.generations[id]; found {
			return item, nil
		}
	}
	var p DiskGeneration
	var machine, layout, request, stage string
	var actor uint32
	var owner, seal sql.NullString
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT "+diskGenerationColumns+" FROM disk_generations WHERE id=?", id).Scan(&p.ID, &machine, &layout, &actor, &request, &stage, &raw, &owner, &seal); err != nil {
		return p, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&p) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateDiskGeneration(p) != nil || p.ID != id || p.Machine.ID != machine || p.Layout.ID != layout || p.ActorUID != actor || p.RequestID != request || p.Stage != stage || p.SuspensionID != owner.String || owner.Valid != (p.SuspensionID != "") || p.SealID != seal.String || seal.Valid != (p.SealID != "") {
		return DiskGeneration{}, ErrDiskGeneration
	}
	rows, err := r.db.QueryContext(ctx, "SELECT id,machine_id,layout_id,position,snapshot_guid FROM disk_generation_members WHERE generation_id=? ORDER BY position", id)
	if err != nil {
		return p, err
	}
	count := 0
	for rows.Next() {
		var member, memberMachine, memberLayout string
		var position int
		var guid sql.NullString
		if err := rows.Scan(&member, &memberMachine, &memberLayout, &position, &guid); err != nil {
			_ = rows.Close()
			return p, err
		}
		if memberMachine != machine || memberLayout != layout || position != count || position >= len(p.Snapshots) || p.Snapshots[position].ID != member || p.Snapshots[position].GUID != guid.String || guid.Valid != (guid.String != "") {
			_ = rows.Close()
			return DiskGeneration{}, ErrDiskGeneration
		}
		count++
	}
	err = errors.Join(rows.Err(), rows.Close())
	if err != nil {
		return p, err
	}
	if count != len(p.Snapshots) {
		return DiskGeneration{}, ErrDiskGeneration
	}
	selected, err := r.storageLayout(ctx, layout)
	if err != nil || !reflect.DeepEqual(selected, p.Layout) {
		return DiskGeneration{}, errors.Join(ErrDiskGeneration, err)
	}
	current, err := r.Machine(ctx, machine)
	if err != nil || current != p.Machine {
		return DiskGeneration{}, errors.Join(ErrDiskGeneration, err)
	}

	if p.SealID != "" {
		if err := r.sealedGenerationBinding(ctx, p); err != nil {
			return DiskGeneration{}, err
		}
	}
	if p.SuspensionID != "" {
		op, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", p.SuspensionID))
		if err != nil || op.Machine != p.Machine || op.ActorUID != p.ActorUID || op.CheckpointRequestID != p.RequestID || op.Source.Plan.StorageLayout == nil || !reflect.DeepEqual(*op.Source.Plan.StorageLayout, p.Layout) {
			return DiskGeneration{}, errors.Join(ErrDiskGeneration, err)
		}
	}
	if p.Stage == "ready" && p.SealID != "" && read != nil && read.registry == r {
		read.generations[id] = p
	}
	return p, nil
}
func (r *Registry) diskGenerations(ctx context.Context, machine string) ([]DiskGeneration, error) {
	query := "SELECT id FROM disk_generations"
	var args []any
	if machine != "" {
		query += " WHERE machine_id=?"
		args = append(args, machine)
	}
	rows, err := r.db.QueryContext(ctx, query+" ORDER BY id", args...)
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
	var items []DiskGeneration
	for _, id := range ids {
		p, err := r.diskGeneration(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, p)
	}
	return items, nil
}
func (r *Registry) DiskGenerations(ctx context.Context) ([]DiskGeneration, error) {
	return r.diskGenerations(ctx, "")
}
func (r *Registry) diskGenerationBusy(ctx context.Context, machine, owner string) error {
	var count int
	err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM disk_generations WHERE machine_id=? AND stage='planned' AND id<>?", machine, owner).Scan(&count)
	if err != nil || count != 0 {
		return errors.Join(ErrDiskGeneration, err)
	}
	return nil
}
func (r *Registry) saveDiskGeneration(ctx context.Context, p DiskGeneration) error {
	if err := validateDiskGeneration(p); err != nil {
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
	result, err := tx.ExecContext(ctx, "UPDATE disk_generations SET stage=?,record=? WHERE id=? AND machine_id=? AND layout_id=? AND actor_uid=? AND request_id=? AND stage='planned' AND owner_suspension_id IS ? AND owner_seal_id IS ?", p.Stage, raw, p.ID, p.Machine.ID, p.Layout.ID, p.ActorUID, p.RequestID, sql.NullString{String: p.SuspensionID, Valid: p.SuspensionID != ""}, sql.NullString{String: p.SealID, Valid: p.SealID != ""})
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	for i, s := range p.Snapshots {
		guid := sql.NullString{String: s.GUID, Valid: s.GUID != ""}
		result, err := tx.ExecContext(ctx, "UPDATE disk_generation_members SET snapshot_guid=? WHERE id=? AND generation_id=? AND position=? AND (snapshot_guid IS NULL OR snapshot_guid=?)", guid, s.ID, p.ID, i, guid)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func diskGenerationPurposeEligible(p DiskGeneration) bool {
	if p.SealID == "" {
		return storagePurposeEligible(p.Machine.Spec)
	}
	return p.Machine.Spec.Purpose == BaseBuilderPurpose && p.Machine.Spec.GenerationID == "" && p.Machine.Spec.GuestIdentity == 0
}

func insertDiskGeneration(ctx context.Context, tx *sql.Tx, p DiskGeneration) error {
	if err := validateDiskGeneration(p); err != nil {
		return err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO disk_generations(id,machine_id,layout_id,actor_uid,request_id,stage,record,owner_suspension_id,owner_seal_id) VALUES(?,?,?,?,?,'planned',?,?,?)", p.ID, p.Machine.ID, p.Layout.ID, p.ActorUID, p.RequestID, raw, sql.NullString{String: p.SuspensionID, Valid: p.SuspensionID != ""}, sql.NullString{String: p.SealID, Valid: p.SealID != ""}); err != nil {
		return err
	}
	for i, s := range p.Snapshots {
		if _, err := tx.ExecContext(ctx, "INSERT INTO disk_generation_members(id,generation_id,machine_id,layout_id,position) VALUES(?,?,?,?,?)", s.ID, p.ID, p.Machine.ID, p.Layout.ID, i); err != nil {
			return err
		}
	}
	return nil
}
