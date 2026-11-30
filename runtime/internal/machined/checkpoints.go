package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const checkpointTimeout = 2 * time.Minute
const checkpointColumns = "id,machine_id,root_id,actor_uid,request_id,stage,record"

// RootCheckpoint is an immutable disk snapshot, not a RAM state or portable
// backup. It records the source definition and root before native effects.
// Application consistency still depends on the source's shutdown boundary.
type RootCheckpoint struct {
	ID           string    `json:"id" yaml:"id"`
	RequestID    string    `json:"request_id" yaml:"request_id"`
	ActorUID     uint32    `json:"actor_uid" yaml:"actor_uid"`
	Machine      Machine   `json:"machine" yaml:"machine"`
	Root         RootDisk  `json:"root" yaml:"root"`
	Stage        string    `json:"stage" yaml:"stage"`
	SnapshotGUID string    `json:"snapshot_guid,omitempty" yaml:"snapshot_guid,omitempty"`
	CreatedAt    time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time `json:"updated_at" yaml:"updated_at"`
	ErrorCode    string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

func validateCheckpoint(item RootCheckpoint) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || !importIDPattern.MatchString(item.Machine.ID) || !importIDPattern.MatchString(item.Root.ID) || item.Root.MachineID != item.Machine.ID || item.Root.Stage != "ready" || !validDiskGUID(item.Root.GUID) || item.Root.CapacityBytes < 8<<30 || item.Root.CapacityBytes > 65536<<30 || item.Root.CapacityBytes != int64(item.Machine.Spec.DiskGiB)<<30 {
		return ErrStorageConflict
	}
	if item.Stage != "planned" && item.Stage != "ready" || item.Stage == "ready" && !validDiskGUID(item.SnapshotGUID) || item.Stage == "planned" && item.SnapshotGUID != "" {
		return ErrStorageConflict
	}
	return nil
}

func scanCheckpoint(row interface{ Scan(...any) error }) (RootCheckpoint, error) {
	var item RootCheckpoint
	var id, machine, root, request, stage string
	var actor uint32
	var payload []byte
	if err := row.Scan(&id, &machine, &root, &actor, &request, &stage, &payload); err != nil {
		return item, err
	}
	if err := json.Unmarshal(payload, &item); err != nil {
		return item, err
	}
	if err := validateCheckpoint(item); err != nil {
		return item, err
	}
	if item.ID != id || item.Machine.ID != machine || item.Root.ID != root || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrStorageConflict
	}
	return item, nil
}

// rootCheckpointBusy is called under launchMu before granting a new writer.
// Pending snapshots retain their exclusion across manager death and failed
// publication. Only a successful snapshot acknowledgement releases it.
func (r *Registry) rootCheckpointBusy(ctx context.Context, id string) error {
	if err := r.diskGenerationBusy(ctx, id, ""); err != nil {
		return err
	}
	return r.rootCheckpointInputsBusy(ctx, id)
}

func (r *Registry) rootCheckpointInputsBusy(ctx context.Context, id string) error {
	if err := r.rootRestoreBusy(ctx, id); err != nil {
		return err
	}
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM root_checkpoints WHERE machine_id=? AND stage='planned'", id).Scan(&count); err != nil {
		return err
	}
	if count != 0 {
		return fmt.Errorf("%w: finish the pending root checkpoint before starting this machine", ErrLaunchConflict)
	}
	return nil
}

func (r *Registry) reserveCheckpoint(ctx context.Context, id, request string, actor uint32, suspension string) (RootCheckpoint, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	item, err := scanCheckpoint(r.db.QueryRowContext(ctx, "SELECT "+checkpointColumns+" FROM root_checkpoints WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.Machine.ID != id || item.ActorUID != actor || item.RequestID != request {
			return item, ErrStorageConflict
		}
		if item.Stage == "ready" {
			return item, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	if err := r.machineWorkBusy(ctx, id, suspension); err != nil {
		return item, err
	}
	var writers int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed')", id).Scan(&writers); err != nil {
		return item, err
	}
	if writers != 0 {
		return item, fmt.Errorf("%w: stop and reconcile the machine before capturing its root", ErrStorageUnavailable)
	}
	if item.ID != "" {
		return item, nil
	}
	if err := r.rootCheckpointBusy(ctx, id); err != nil {
		return item, err
	}
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return item, err
	}
	root, err := r.rootDisk(ctx, id)
	if err != nil {
		return item, err
	}
	if root == nil || root.Stage != "ready" {
		return item, fmt.Errorf("%w: prepare the source root first", ErrStorageUnavailable)
	}
	checkpointID, err := newResourceID()
	if err != nil {
		return item, err
	}
	now := time.Now().UTC()
	item = RootCheckpoint{ID: checkpointID, RequestID: request, ActorUID: actor, Machine: machine, Root: *root, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if err := validateCheckpoint(item); err != nil {
		return item, err
	}
	payload, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO root_checkpoints(id,machine_id,root_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,'planned',?)", item.ID, id, root.ID, actor, request, payload)
	return item, err
}

func (r *Registry) saveCheckpoint(ctx context.Context, item RootCheckpoint) error {
	payload, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE root_checkpoints SET stage=?,record=? WHERE id=?", item.Stage, payload, item.ID)
	return diskJournalResult(result, err)
}

// CheckpointRoot holds the existing storage owner across native effects, but
// releases launchMu after committing intent. Unrelated stops remain available.
func (r *Registry) CheckpointRoot(ctx context.Context, id, request string, actor uint32) (RootCheckpoint, error) {
	if !importIDPattern.MatchString(request) {
		return RootCheckpoint{}, ErrStorageRequest
	}
	if !importIDPattern.MatchString(id) {
		return RootCheckpoint{}, ErrMachineNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	return r.checkpointRootLocked(ctx, id, request, actor)
}

func (r *Registry) checkpointRootLocked(ctx context.Context, id, request string, actor uint32) (RootCheckpoint, error) {
	return r.checkpointSuspensionRootLocked(ctx, id, request, actor, "")
}

func (r *Registry) checkpointSuspensionRootLocked(ctx context.Context, id, request string, actor uint32, suspension string) (RootCheckpoint, error) {
	if err := r.destructionBusy(ctx, id); err != nil {
		return RootCheckpoint{}, err
	}
	item, err := r.reserveCheckpoint(ctx, id, request, actor, suspension)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (RootCheckpoint, error) {
		if item.Stage == "ready" {
			return item, fmt.Errorf("%w: %w", ErrStorageUnavailable, cause)
		}
		item.ErrorCode, item.UpdatedAt = "root-checkpoint-incomplete", time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return item, errors.Join(fmt.Errorf("%w: %w", ErrStorageUnavailable, cause), r.saveCheckpoint(cleanup, item))
	}
	if err := r.completeCheckpoint(ctx, &item); err != nil {
		return fail(err)
	}
	return item, nil
}

// Caller holds storageMu and owns admission. Normal captures reserve first;
// destruction can only finish an exact transferred intent after process retirement.
func (r *Registry) completeCheckpoint(ctx context.Context, item *RootCheckpoint) error {
	store, err := r.storageRecord(ctx)
	if err != nil {
		return err
	}
	if store == nil || store.Stage != "ready" || store.ID != item.Root.StoreID {
		return ErrStorageUnavailable
	}
	if item.Stage == "ready" {
		guid, err := r.diskHost.InspectCheckpoint(ctx, *store, *item)
		if err != nil {
			return err
		}
		if guid != item.SnapshotGUID {
			return errors.New("retained root checkpoint identity changed")
		}
		return nil
	}
	template, err := r.inspectRootLineage(ctx, item.Machine, *store, item.Root)
	if err != nil {
		return err
	}
	guid, err := r.diskHost.CreateCheckpoint(ctx, *store, template, *item)
	if err != nil {
		return err
	}
	if !validDiskGUID(guid) {
		return errors.New("invalid root checkpoint identity")
	}
	item.Stage, item.SnapshotGUID, item.ErrorCode, item.UpdatedAt = "ready", guid, "", time.Now().UTC()
	return r.saveCheckpoint(ctx, *item)
}

func (r *Registry) RootCheckpoints(ctx context.Context) ([]RootCheckpoint, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+checkpointColumns+" FROM root_checkpoints ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []RootCheckpoint{}
	for rows.Next() {
		item, err := scanCheckpoint(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
