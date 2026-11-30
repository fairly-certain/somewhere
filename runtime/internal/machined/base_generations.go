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

const BaseVerificationPurpose = "base-verification"
const generationColumns = "id,capture_id,checkpoint_id,disk_generation_id,actor_uid,request_id,record"

var ErrBaseGeneration = errors.New("base candidate requires a retained checked capture; inspect its provenance and immutable snapshot")

// BaseGeneration is an immutable candidate, not a published application base.
// Only the verification-clone operation may consume candidates in this version.
type BaseGeneration struct {
	DiskGenerationID  string    `json:"disk_generation_id,omitempty" yaml:"disk_generation_id,omitempty"`
	StorageSHA256     string    `json:"storage_sha256,omitempty" yaml:"storage_sha256,omitempty"`
	SnapshotSetSHA256 string    `json:"snapshot_set_sha256,omitempty" yaml:"snapshot_set_sha256,omitempty"`
	ID                string    `json:"id" yaml:"id"`
	CaptureID         string    `json:"capture_id" yaml:"capture_id"`
	CheckpointID      string    `json:"checkpoint_id,omitempty" yaml:"checkpoint_id,omitempty"`
	SnapshotGUID      string    `json:"snapshot_guid,omitempty" yaml:"snapshot_guid,omitempty"`
	ActorUID          uint32    `json:"actor_uid" yaml:"actor_uid"`
	RequestID         string    `json:"request_id" yaml:"request_id"`
	CreatedAt         time.Time `json:"created_at" yaml:"created_at"`
}

type BaseGenerationRequest struct {
	StorageLayoutID string `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	RequestID       string `json:"request_id" yaml:"request_id"`
	CaptureID       string `json:"capture_id" yaml:"capture_id"`
}

type VerificationCloneRequest struct {
	StorageLayoutID string `json:"storage_layout_id,omitempty" yaml:"storage_layout_id,omitempty"`
	RequestID       string `json:"request_id" yaml:"request_id"`
	GenerationID    string `json:"generation_id" yaml:"generation_id"`
	Name            string `json:"name" yaml:"name"`
	CPUs            uint32 `json:"cpus" yaml:"cpus"`
	MemoryMiB       uint32 `json:"memory_mib" yaml:"memory_mib"`
	DiskGiB         uint32 `json:"disk_gib" yaml:"disk_gib"`
}

func validateGeneration(item BaseGeneration) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.CaptureID) || !importIDPattern.MatchString(item.RequestID) {
		return ErrBaseGeneration
	}
	if item.DiskGenerationID == "" {
		if !importIDPattern.MatchString(item.CheckpointID) || !validDiskGUID(item.SnapshotGUID) || item.StorageSHA256 != "" || item.SnapshotSetSHA256 != "" {
			return ErrBaseGeneration
		}
	} else if !importIDPattern.MatchString(item.DiskGenerationID) || item.CheckpointID != "" || item.SnapshotGUID != "" || !artifactDigestPattern.MatchString(item.StorageSHA256) || !artifactDigestPattern.MatchString(item.SnapshotSetSHA256) || item.CreatedAt.IsZero() {
		return ErrBaseGeneration
	}
	return nil
}

func scanGeneration(row interface{ Scan(...any) error }) (BaseGeneration, error) {
	var item BaseGeneration
	var id, capture, request string
	var checkpoint, generation sql.NullString
	var actor uint32
	var data []byte
	if err := row.Scan(&id, &capture, &checkpoint, &generation, &actor, &request, &data); err != nil {
		return item, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&item) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return item, ErrBaseGeneration
	}
	if validateGeneration(item) != nil || item.ID != id || item.CaptureID != capture || item.CheckpointID != checkpoint.String || checkpoint.Valid != (item.DiskGenerationID == "") || item.DiskGenerationID != generation.String || generation.Valid != (item.DiskGenerationID != "") || item.ActorUID != actor || item.RequestID != request {
		return item, ErrBaseGeneration
	}
	return item, nil
}

func (r *Registry) baseGeneration(ctx context.Context, id string) (BaseGeneration, error) {
	item, err := scanGeneration(r.db.QueryRowContext(ctx, "SELECT "+generationColumns+" FROM base_generations WHERE id=?", id))
	if err == nil && item.DiskGenerationID != "" {
		_, err = r.completeCandidateSource(ctx, item)
	}
	return item, err
}

func (r *Registry) BaseGenerations(ctx context.Context) ([]BaseGeneration, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM base_generations ORDER BY id")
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
	items := []BaseGeneration{}
	for _, id := range ids {
		item, err := r.baseGeneration(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

// generationCheckpoint resolves only the canonical capture and checkpoint.
// It never substitutes an ordinary checkpoint or recreates a missing snapshot.
func (r *Registry) generationCheckpoint(ctx context.Context, item BaseGeneration) (RootCheckpoint, error) {
	if item.DiskGenerationID != "" {
		return RootCheckpoint{}, ErrBaseGeneration
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", item.CaptureID))
	if err != nil || capture.Stage != "captured" || capture.Complete != nil || capture.CheckpointID != item.CheckpointID {
		return RootCheckpoint{}, errors.Join(ErrBaseGeneration, err)
	}
	seal, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", capture.ReservationID))
	if err != nil || seal.Stage != "held" || seal.Machine.Spec.Purpose != BaseBuilderPurpose {
		return RootCheckpoint{}, errors.Join(ErrBaseGeneration, err)
	}
	prepared, err := r.builderPreparation(ctx, item.CaptureID)
	if err != nil || prepared.Stage != "prepared" || prepared.Binding != capture.Binding || capture.Binding.RootGUID != seal.Root.GUID || capture.Binding.RootID != seal.Root.ID || capture.Binding.MachineID != seal.Machine.ID || capture.Binding.AttemptID != seal.AttemptID || capture.Binding.HostBootID != seal.HostBootID || capture.Binding.GuestBootID != seal.GuestBootID || capture.Binding.InvocationID != seal.InvocationID {
		return RootCheckpoint{}, errors.Join(ErrBaseGeneration, err)
	}
	cp, err := r.captureCheckpoint(ctx, capture, seal)
	if err != nil || cp.SnapshotGUID != item.SnapshotGUID {
		return cp, errors.Join(ErrBaseGeneration, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != cp.Root.StoreID {
		return cp, errors.Join(ErrBaseGeneration, err)
	}
	guid, err := r.diskHost.InspectCheckpoint(ctx, *store, cp)
	if err != nil || guid != item.SnapshotGUID {
		return cp, errors.Join(ErrBaseGeneration, err)
	}
	return cp, nil
}

// PrepareBaseGeneration registers a captured snapshot as an immutable candidate.
// Publication and application verification are deliberately separate operations.
func (r *Registry) PrepareBaseGeneration(ctx context.Context, request BaseGenerationRequest, actor uint32) (BaseGeneration, error) {
	if !importIDPattern.MatchString(request.RequestID) || !importIDPattern.MatchString(request.CaptureID) || request.StorageLayoutID != "" && !importIDPattern.MatchString(request.StorageLayoutID) {
		return BaseGeneration{}, ErrBaseGeneration
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	previous, err := scanGeneration(r.db.QueryRowContext(ctx, "SELECT "+generationColumns+" FROM base_generations WHERE actor_uid=? AND request_id=?", actor, request.RequestID))
	if err == nil {
		if previous.CaptureID != request.CaptureID || (request.StorageLayoutID == "") != (previous.DiskGenerationID == "") {
			return previous, ErrBaseGeneration
		}
		if previous.DiskGenerationID != "" {
			g, err := r.completeCandidateSource(ctx, previous)
			if err != nil || g.Layout.ID != request.StorageLayoutID {
				return previous, errors.Join(ErrBaseGeneration, err)
			}
			return previous, nil
		}
		_, err := r.generationCheckpoint(ctx, previous)
		return previous, err
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if request.StorageLayoutID != "" {
		return r.prepareCompleteCandidate(ctx, request, actor)
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", request.CaptureID))
	if err != nil || capture.Stage != "captured" || capture.Complete != nil {
		return BaseGeneration{}, errors.Join(ErrBaseGeneration, err)
	}
	cp, err := scanCheckpoint(r.db.QueryRowContext(ctx, "SELECT "+checkpointColumns+" FROM root_checkpoints WHERE id=?", capture.CheckpointID))
	if err != nil {
		return BaseGeneration{}, err
	}
	id, err := newResourceID()
	if err != nil {
		return BaseGeneration{}, err
	}
	item := BaseGeneration{ID: id, CaptureID: request.CaptureID, CheckpointID: cp.ID, SnapshotGUID: cp.SnapshotGUID, ActorUID: actor, RequestID: request.RequestID, CreatedAt: time.Now().UTC()}
	if validateGeneration(item) != nil {
		return item, ErrBaseGeneration
	}
	if _, err := r.generationCheckpoint(ctx, item); err != nil {
		return item, err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO base_generations(id,capture_id,checkpoint_id,actor_uid,request_id,record) VALUES(?,?,?,?,?,?)", id, item.CaptureID, item.CheckpointID, actor, item.RequestID, data)
	return item, err
}

func (r *Registry) CreateVerificationClone(ctx context.Context, request VerificationCloneRequest, actor uint32) (MachineReceipt, error) {
	if request.StorageLayoutID != "" {
		return r.createCompleteVerificationClone(ctx, request, actor)
	}
	if !importIDPattern.MatchString(request.GenerationID) {
		return MachineReceipt{}, ErrBaseGeneration
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	generation, err := r.baseGeneration(ctx, request.GenerationID)
	if err != nil {
		return MachineReceipt{}, err
	}
	cp, err := r.generationCheckpoint(ctx, generation)
	if err != nil || int64(request.DiskGiB)<<30 < cp.Root.CapacityBytes {
		return MachineReceipt{}, errors.Join(ErrBaseGeneration, err)
	}
	spec := MachineSpec{Name: request.Name, CPUs: request.CPUs, MemoryMiB: request.MemoryMiB, DiskGiB: request.DiskGiB, ImageSHA256: cp.Machine.Spec.ImageSHA256, KernelSHA256: cp.Machine.Spec.KernelSHA256, VMMSHA256: cp.Machine.Spec.VMMSHA256}
	definition := DefineMachineRequest{RequestID: request.RequestID, Spec: spec}
	if err := validateDefinition(definition); err != nil {
		return MachineReceipt{}, err
	}
	definition.Spec.Purpose, definition.Spec.GenerationID, definition.Spec.GuestIdentity = BaseVerificationPurpose, generation.ID, 1
	previous, readErr := scanMachine(r.db.QueryRowContext(ctx, "SELECT id,spec,record,generation_id FROM machines WHERE owner_uid=? AND request_id=?", actor, request.RequestID))
	if readErr == nil {
		definition.Spec.GuestIdentity = previous.Spec.GuestIdentity
	} else if !errors.Is(readErr, sql.ErrNoRows) {
		return MachineReceipt{}, readErr
	}
	result, err := r.defineMachine(ctx, definition, actor)
	if err != nil {
		return result, err
	}
	_, err = r.prepareRootDiskLocked(ctx, result.Machine.ID, actor)
	return result, err
}
