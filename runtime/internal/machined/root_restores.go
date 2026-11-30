package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrRootRestore = errors.New("root restoration is incomplete; retain both checkpoints and inspect the restore record")

const rootRestoreColumns = "id,machine_id,root_id,source_checkpoint_id,preservation_checkpoint_id,actor_uid,request_id,stage,record"

// RootRestore retains both disk generations before replacing an owned stopped
// root. A ready record is historical evidence, not a continuously valid digest.
type RootRestore struct {
	ID                       string           `json:"id" yaml:"id"`
	RequestID                string           `json:"request_id" yaml:"request_id"`
	ActorUID                 uint32           `json:"actor_uid" yaml:"actor_uid"`
	Machine                  Machine          `json:"machine" yaml:"machine"`
	Root                     RootDisk         `json:"root" yaml:"root"`
	Source                   RootCheckpoint   `json:"source" yaml:"source"`
	PreservationCheckpointID string           `json:"preservation_checkpoint_id" yaml:"preservation_checkpoint_id"`
	Stage                    string           `json:"stage" yaml:"stage"`
	ScratchGUID              string           `json:"scratch_guid,omitempty" yaml:"scratch_guid,omitempty"`
	SourceFilesystem         CleanRoot        `json:"source_filesystem" yaml:"source_filesystem"`
	Copy                     RootCopyEvidence `json:"copy" yaml:"copy"`
	CreatedAt                time.Time        `json:"created_at" yaml:"created_at"`
	UpdatedAt                time.Time        `json:"updated_at" yaml:"updated_at"`
	ErrorCode                string           `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// RootRestoreReview describes intended effects without allocating a snapshot,
// scratch volume or destination writer. Source cleanliness is checked on apply.
type RootRestoreReview struct {
	Machine                      Machine        `json:"machine" yaml:"machine"`
	Root                         RootDisk       `json:"root" yaml:"root"`
	Source                       RootCheckpoint `json:"source" yaml:"source"`
	PreservationSnapshotRequired bool           `json:"preservation_snapshot_required" yaml:"preservation_snapshot_required"`
	RequiredPoolFreeBytes        int64          `json:"required_pool_free_bytes" yaml:"required_pool_free_bytes"`
	RequiredHostFreeBytes        int64          `json:"required_host_free_bytes" yaml:"required_host_free_bytes"`
}

func restoreABICompatible(machine Machine, root RootDisk, source RootCheckpoint) bool {
	return validateCheckpoint(source) == nil && source.Stage == "ready" && source.Machine.ID == machine.ID && source.Root.ID == root.ID && source.Root.GUID == root.GUID && source.Root.StoreID == root.StoreID && source.Root.CapacityBytes == root.CapacityBytes && source.Root.TemplateID == root.TemplateID && source.Root.GenerationID == root.GenerationID && source.Machine.Architecture == machine.Architecture && source.Machine.Spec.ImageSHA256 == machine.Spec.ImageSHA256 && source.Machine.Spec.KernelSHA256 == machine.Spec.KernelSHA256 && source.Machine.Spec.VMMSHA256 == machine.Spec.VMMSHA256
}

func validateRootRestore(item RootRestore) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || !importIDPattern.MatchString(item.PreservationCheckpointID) || item.PreservationCheckpointID == item.Source.ID || item.Root.MachineID != item.Machine.ID || item.Root.Stage != "ready" || !restoreABICompatible(item.Machine, item.Root, item.Source) {
		return ErrRootRestore
	}
	switch item.Stage {
	case "preserving", "preparing", "copying", "cleanup", "ready", "abandoned":
	default:
		return ErrRootRestore
	}
	if item.ScratchGUID != "" && !validDiskGUID(item.ScratchGUID) || item.Copy.WrittenBytes < 0 || item.Copy.WrittenBytes > item.Root.CapacityBytes {
		return ErrRootRestore
	}
	if item.Copy.Bytes != 0 || item.Copy.SHA256 != "" {
		if item.Copy.Bytes != item.Root.CapacityBytes || !artifactDigestPattern.MatchString(item.Copy.SHA256) {
			return ErrRootRestore
		}
	}
	if item.Stage == "copying" || item.Stage == "cleanup" || item.Stage == "ready" {
		if !validDiskGUID(item.ScratchGUID) || item.SourceFilesystem.Bytes != item.Root.CapacityBytes || !importIDPattern.MatchString(item.SourceFilesystem.UUID) || !artifactDigestPattern.MatchString(item.SourceFilesystem.SuperblockSHA256) {
			return ErrRootRestore
		}
	}
	if (item.Stage == "cleanup" || item.Stage == "ready") && item.Copy.Bytes != item.Root.CapacityBytes {
		return ErrRootRestore
	}
	return nil
}

func scanRootRestore(row interface{ Scan(...any) error }) (RootRestore, error) {
	var item RootRestore
	var id, machine, root, source, before, request, stage string
	var actor uint32
	var payload []byte
	if err := row.Scan(&id, &machine, &root, &source, &before, &actor, &request, &stage, &payload); err != nil {
		return item, err
	}
	if json.Unmarshal(payload, &item) != nil || validateRootRestore(item) != nil || item.ID != id || item.Machine.ID != machine || item.Root.ID != root || item.Source.ID != source || item.PreservationCheckpointID != before || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrRootRestore
	}
	return item, nil
}

func (r *Registry) rootCheckpoint(ctx context.Context, id string) (RootCheckpoint, error) {
	return scanCheckpoint(r.db.QueryRowContext(ctx, "SELECT "+checkpointColumns+" FROM root_checkpoints WHERE id=?", id))
}

func (r *Registry) RootRestores(ctx context.Context) ([]RootRestore, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+rootRestoreColumns+" FROM root_restores ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []RootRestore{}
	for rows.Next() {
		item, err := scanRootRestore(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) saveRootRestore(ctx context.Context, item RootRestore) error {
	if err := validateRootRestore(item); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE root_restores SET stage=?,record=? WHERE id=?", item.Stage, data, item.ID)
	return diskJournalResult(result, err)
}

func (r *Registry) rootRestoreBusy(ctx context.Context, machine string) error {
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM root_restores WHERE machine_id=? AND stage NOT IN ('ready','abandoned')", machine).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%w: finish the pending root restoration before granting a disk writer", ErrLaunchConflict)
	}
	return nil
}

func (r *Registry) rootRestoreInputs(ctx context.Context, machineID, checkpointID string) (Machine, RootDisk, RootCheckpoint, error) {
	if !importIDPattern.MatchString(machineID) || !importIDPattern.MatchString(checkpointID) {
		return Machine{}, RootDisk{}, RootCheckpoint{}, ErrRootRestore
	}
	machine, err := r.Machine(ctx, machineID)
	if err != nil {
		return machine, RootDisk{}, RootCheckpoint{}, err
	}
	root, err := r.rootDisk(ctx, machineID)
	if err != nil || root == nil || root.Stage != "ready" {
		return machine, RootDisk{}, RootCheckpoint{}, errors.Join(ErrRootRestore, err)
	}
	source, err := r.rootCheckpoint(ctx, checkpointID)
	if err != nil || !restoreABICompatible(machine, *root, source) {
		return machine, *root, source, errors.Join(ErrRootRestore, err)
	}
	return machine, *root, source, nil
}

func (r *Registry) ReviewRootRestore(ctx context.Context, machineID, checkpointID string) (RootRestoreReview, error) {
	machine, root, source, err := r.rootRestoreInputs(ctx, machineID, checkpointID)
	if err != nil {
		return RootRestoreReview{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != root.StoreID {
		return RootRestoreReview{}, errors.Join(ErrRootRestore, err)
	}
	if _, err := r.inspectRootLineage(ctx, machine, *store, root); err != nil {
		return RootRestoreReview{}, err
	}
	if guid, err := r.diskHost.InspectCheckpoint(ctx, *store, source); err != nil || guid != source.SnapshotGUID {
		return RootRestoreReview{}, errors.Join(ErrRootRestore, err)
	}
	return RootRestoreReview{Machine: machine, Root: root, Source: source, PreservationSnapshotRequired: true, RequiredPoolFreeBytes: root.CapacityBytes + 1<<30, RequiredHostFreeBytes: root.CapacityBytes + 64<<30}, nil
}

func (r *Registry) reserveRootRestore(ctx context.Context, machineID, checkpointID, requestID string, actor uint32) (RootRestore, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	previous, err := scanRootRestore(r.db.QueryRowContext(ctx, "SELECT "+rootRestoreColumns+" FROM root_restores WHERE actor_uid=? AND request_id=?", actor, requestID))
	if err == nil {
		if previous.Machine.ID != machineID || previous.Source.ID != checkpointID || previous.Stage == "abandoned" {
			return previous, ErrRootRestore
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if !importIDPattern.MatchString(requestID) {
		return previous, ErrRootRestore
	}
	if err := r.builderSealBusy(ctx, machineID); err != nil {
		return previous, err
	}
	if err := r.rootCheckpointBusy(ctx, machineID); err != nil {
		return previous, err
	}
	var writers int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed')", machineID).Scan(&writers); err != nil || writers != 0 || r.guestStreams[machineID] != 0 {
		return previous, errors.Join(ErrRootRestore, err)
	}
	machine, root, source, err := r.rootRestoreInputs(ctx, machineID, checkpointID)
	if err != nil {
		return previous, err
	}
	id, err := newResourceID()
	if err != nil {
		return previous, err
	}
	checkpoint, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	before := RootCheckpoint{ID: checkpoint, RequestID: checkpoint, ActorUID: actor, Machine: machine, Root: root, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	item := RootRestore{ID: id, RequestID: requestID, ActorUID: actor, Machine: machine, Root: root, Source: source, PreservationCheckpointID: checkpoint, Stage: "preserving", CreatedAt: now, UpdatedAt: now}
	if validateCheckpoint(before) != nil || validateRootRestore(item) != nil {
		return item, ErrRootRestore
	}
	checkpointData, err := json.Marshal(before)
	if err != nil {
		return item, err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO root_checkpoints(id,machine_id,root_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,'planned',?)", checkpoint, machineID, root.ID, actor, checkpoint, checkpointData); err != nil {
		return item, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO root_restores(id,machine_id,root_id,source_checkpoint_id,preservation_checkpoint_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?,'preserving',?)", id, machineID, root.ID, source.ID, checkpoint, actor, requestID, data); err != nil {
		return item, err
	}
	return item, tx.Commit()
}
