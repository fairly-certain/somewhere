package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

var ErrSuspension = errors.New("saved machine state is retained; inspect or resume its suspension operation")

const suspensionColumns = "id,machine_id,actor_uid,request_id,stage,record"
const memoryCaptureColumns = "id,suspension_id,machine_id,stage,record"
const suspensionTimeout = 30 * time.Minute

type MachineSuspension struct {
	ID                  string           `json:"id" yaml:"id"`
	Machine             Machine          `json:"machine" yaml:"machine"`
	Source              LaunchAttempt    `json:"source" yaml:"source"`
	ActorUID            uint32           `json:"actor_uid" yaml:"actor_uid"`
	RequestID           string           `json:"request_id" yaml:"request_id"`
	Stage               string           `json:"stage" yaml:"stage"`
	CaptureID           string           `json:"capture_id" yaml:"capture_id"`
	CheckpointRequestID string           `json:"checkpoint_request_id" yaml:"checkpoint_request_id"`
	Generation          *SavedGeneration `json:"generation,omitempty" yaml:"generation,omitempty"`
	ErrorCode           string           `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	// ErrorDetail names the step that refused and its cause. It may hold host
	// paths and digests; only the administration socket serves it.
	ErrorDetail string    `json:"error_detail,omitempty" yaml:"error_detail,omitempty"`
	CreatedAt   time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" yaml:"updated_at"`
}

type MemoryCapture struct {
	ID           string             `json:"id" yaml:"id"`
	SuspensionID string             `json:"suspension_id" yaml:"suspension_id"`
	MachineID    string             `json:"machine_id" yaml:"machine_id"`
	Stage        string             `json:"stage" yaml:"stage"`
	Artifacts    *SnapshotArtifacts `json:"artifacts,omitempty" yaml:"artifacts,omitempty"`
	CreatedAt    time.Time          `json:"created_at" yaml:"created_at"`
}

type SavedGeneration struct {
	Disks      *DiskGeneration   `json:"disks,omitempty" yaml:"disks,omitempty"`
	ID         string            `json:"id" yaml:"id"`
	Machine    Machine           `json:"machine" yaml:"machine"`
	SourceID   string            `json:"source_id" yaml:"source_id"`
	Checkpoint RootCheckpoint    `json:"checkpoint,omitzero" yaml:"checkpoint,omitempty"`
	Artifacts  SnapshotArtifacts `json:"artifacts" yaml:"artifacts"`
	CreatedAt  time.Time         `json:"created_at" yaml:"created_at"`
}

func (r *Registry) suspensionBusy(ctx context.Context, machine, owner string) error {
	var held string
	err := r.db.QueryRowContext(ctx, "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine).Scan(&held)
	if errors.Is(err, sql.ErrNoRows) && owner == "" {
		return nil
	}
	if err != nil || held != owner || owner == "" {
		return errors.Join(ErrSuspension, err)
	}
	return nil
}

func validateSuspension(item MachineSuspension) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.Machine.ID) || !importIDPattern.MatchString(item.Source.ID) || item.Source.MachineID != item.Machine.ID || item.Source.Mode != machineMode || item.Source.Stage != "running" || item.Source.Desired != "running" || !item.Source.Process.ControlReady || item.Source.Plan.Spec != item.Machine.Spec || !importIDPattern.MatchString(item.RequestID) || !importIDPattern.MatchString(item.CaptureID) || !importIDPattern.MatchString(item.CheckpointRequestID) || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
		return ErrSuspension
	}
	if item.Stage != "capturing" && item.Stage != "captured" && item.Stage != "checkpointing" && item.Stage != "ready" && item.Stage != "abandoning" && item.Stage != "abandoned" || item.ErrorCode != "" && item.ErrorCode != "machine-suspension-incomplete" || item.ErrorCode == "" && item.ErrorDetail != "" || refusalDetail(errors.New(item.ErrorDetail)) != item.ErrorDetail || (item.Stage == "ready") != (item.Generation != nil) {
		return ErrSuspension
	}
	if item.Generation != nil && (validateSavedGeneration(*item.Generation) != nil || item.Generation.ID != item.ID || item.Generation.Machine != item.Machine || item.Generation.SourceID != item.Source.ID || item.Generation.Artifacts.ID != item.CaptureID || item.Generation.checkpointRequestID() != item.CheckpointRequestID) {
		return ErrSuspension
	}
	if item.Generation != nil && item.Generation.Disks != nil && (!generationMatchesLaunch(*item.Generation, item.Source.Plan) || snapshotArtifactsForSource(item.Source, item.Generation.Artifacts) != nil) {
		return ErrSuspension
	}
	return nil
}

func validateSavedGeneration(item SavedGeneration) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.SourceID) || item.CreatedAt.IsZero() || validateSavedStorage(item) != nil || item.Artifacts.SuspensionID != item.ID || item.Artifacts.MachineID != item.Machine.ID || item.Artifacts.SourceID != item.SourceID {
		return ErrSuspension
	}
	return validateSnapshotArtifacts(item.Artifacts)
}

func scanSuspension(row interface{ Scan(...any) error }) (MachineSuspension, error) {
	var item MachineSuspension
	var id, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateSuspension(item) != nil || item.ID != id || item.Machine.ID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrSuspension
	}
	return item, nil
}

func (r *Registry) Suspensions(ctx context.Context) ([]MachineSuspension, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineSuspension{}
	for rows.Next() {
		item, err := scanSuspension(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) saveSuspension(ctx context.Context, item MachineSuspension) error {
	if err := validateSuspension(item); err != nil {
		return err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_suspensions SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	return diskJournalResult(result, err)
}

func (r *Registry) reserveSuspension(ctx context.Context, machine, request string, actor uint32) (MachineSuspension, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	var item MachineSuspension
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return item, ErrSuspension
	}
	item, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.Machine.ID != machine {
			return item, ErrSuspension
		}
		return item, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	if err := r.builderSealBusy(ctx, machine); err != nil {
		return item, err
	}
	if err := r.rootCheckpointBusy(ctx, machine); err != nil {
		return item, err
	}
	if r.guestStreams[machine] != 0 {
		return item, ErrSuspension
	}
	definition, err := r.Machine(ctx, machine)
	if err != nil || !storagePurposeEligible(definition.Spec) {
		return item, errors.Join(ErrSuspension, err)
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return item, err
	}
	var source *LaunchAttempt
	for _, a := range attempts {
		if a.MachineID != machine || launchTerminal(a.Stage) {
			continue
		}
		if source != nil || a.Mode != machineMode || a.Stage != "running" || a.Desired != "running" || !a.Process.ControlReady || r.preparations[a.ID] != nil {
			return item, ErrSuspension
		}
		selected := a
		source = &selected
	}
	if source == nil || source.Plan.Spec != definition.Spec {
		return item, ErrSuspension
	}
	root, err := r.rootDisk(ctx, machine)
	if err != nil || root == nil || *root != source.Plan.Root {
		return item, errors.Join(ErrSuspension, err)
	}
	if err := r.validateRootStorageLayout(ctx, definition, *root); err != nil {
		return item, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	capture, err := newResourceID()
	if err != nil {
		return item, err
	}
	checkpoint, err := newResourceID()
	if err != nil {
		return item, err
	}
	now := time.Now().UTC()
	item = MachineSuspension{ID: id, Machine: definition, Source: *source, ActorUID: actor, RequestID: request, Stage: "capturing", CaptureID: capture, CheckpointRequestID: checkpoint, CreatedAt: now, UpdatedAt: now}
	if err := validateSuspension(item); err != nil {
		return item, err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_suspensions(id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?)", id, machine, actor, request, item.Stage, raw); err != nil {
		return item, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_suspension_allocations(machine_id,suspension_id,state) VALUES(?,?,'held') ON CONFLICT(machine_id) DO UPDATE SET suspension_id=excluded.suspension_id,state='held' WHERE machine_suspension_allocations.state='released'", machine, id); err != nil {
		return item, err
	}
	var current string
	if err := tx.QueryRowContext(ctx, "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine).Scan(&current); err != nil || current != id {
		return item, errors.Join(ErrSuspension, err)
	}
	return item, tx.Commit()
}

func scanMemoryCapture(row interface{ Scan(...any) error }) (MemoryCapture, error) {
	var item MemoryCapture
	var id, suspension, machine, stage string
	var raw []byte
	if err := row.Scan(&id, &suspension, &machine, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || item.ID != id || item.SuspensionID != suspension || item.MachineID != machine || item.Stage != stage || !importIDPattern.MatchString(id) || !importIDPattern.MatchString(suspension) || !importIDPattern.MatchString(machine) || item.CreatedAt.IsZero() || stage != "planned" && stage != "incomplete" && stage != "ready" || (stage == "ready") != (item.Artifacts != nil) {
		return item, ErrSuspension
	}
	if item.Artifacts != nil && (validateSnapshotArtifacts(*item.Artifacts) != nil || item.Artifacts.ID != id || item.Artifacts.SuspensionID != suspension || item.Artifacts.MachineID != machine) {
		return item, ErrSuspension
	}
	return item, nil
}

func (r *Registry) memoryCapture(ctx context.Context, item MachineSuspension) (MemoryCapture, error) {
	capture, err := scanMemoryCapture(r.db.QueryRowContext(ctx, "SELECT "+memoryCaptureColumns+" FROM memory_captures WHERE id=?", item.CaptureID))
	if err == nil {
		if capture.SuspensionID != item.ID || capture.MachineID != item.Machine.ID {
			return capture, ErrSuspension
		}
		return capture, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return capture, err
	}
	capture = MemoryCapture{ID: item.CaptureID, SuspensionID: item.ID, MachineID: item.Machine.ID, Stage: "planned", CreatedAt: time.Now().UTC()}
	raw, err := json.Marshal(capture)
	if err != nil {
		return capture, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO memory_captures(id,suspension_id,machine_id,stage,record) VALUES(?,?,?,?,?)", capture.ID, item.ID, capture.MachineID, capture.Stage, raw)
	return capture, err
}

func (r *Registry) saveMemoryCapture(ctx context.Context, item MemoryCapture) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE memory_captures SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	return diskJournalResult(result, err)
}

func (r *Registry) SuspendMachine(ctx context.Context, machine, request string, actor uint32) (MachineSuspension, error) {
	ctx, cancel := context.WithTimeout(ctx, suspensionTimeout)
	defer cancel()
	finish, err := r.beginMachineState(ctx, machine)
	if err != nil {
		return MachineSuspension{}, err
	}
	defer finish()
	item, err := r.reserveSuspension(ctx, machine, request, actor)
	if err != nil || item.Stage == "ready" {
		return item, err
	}
	if err := r.destructionBusy(ctx, machine); err != nil {
		return item, err
	}
	if item.Stage == "abandoning" || item.Stage == "abandoned" {
		return item, ErrSuspension
	}
	// fail keeps the refusal: the record and the reply name the step that
	// refused and its cause, as a refused resume does.
	fail := func(step string, cause error) (MachineSuspension, error) {
		refusal := stepRefusal{step: step, cause: cause}
		item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "machine-suspension-incomplete", refusalDetail(refusal), time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrSuspension, refusal, r.saveSuspension(cleanup, item))
	}
	if err := r.suspensionBusy(ctx, machine, item.ID); err != nil {
		return fail("another operation holds the machine's suspension allocation", err)
	}
	capture, err := r.memoryCapture(ctx, item)
	if err != nil {
		return fail("read the memory capture record", err)
	}
	if item.Stage == "capturing" {
		if capture.Stage == "incomplete" {
			id, err := newResourceID()
			if err != nil {
				return fail("allocate another capture attempt", err)
			}
			item.CaptureID = id
			item.UpdatedAt = time.Now().UTC()
			if err := r.saveSuspension(ctx, item); err != nil {
				return item, err
			}
			capture, err = r.memoryCapture(ctx, item)
			if err != nil {
				return fail("record another capture attempt", err)
			}
		}
		if capture.Stage != "ready" {
			reservations, err := r.captureReservations(ctx)
			if err != nil {
				return fail("capture launch reservations", err)
			}
			artifacts, err := r.snapshots.Capture(ctx, item.Source, capture, reservations)
			if err != nil {
				capture.Stage = "incomplete"
				cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer finish()
				return fail("capture guest memory", errors.Join(err, r.saveMemoryCapture(cleanup, capture)))
			}
			if snapshotArtifactsForSource(item.Source, artifacts) != nil || artifacts.ID != capture.ID || artifacts.SuspensionID != item.ID || artifacts.MachineID != machine || artifacts.SourceID != item.Source.ID {
				return fail("the captured memory does not match its source", ErrSuspension)
			}
			capture.Artifacts, capture.Stage = &artifacts, "ready"
			if err := r.saveMemoryCapture(ctx, capture); err != nil {
				return fail("record the captured memory", err)
			}
		}

		item.Stage, item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "captured", "", "", time.Now().UTC()
		if err := r.saveSuspension(ctx, item); err != nil {
			return item, err
		}
	}
	if capture.Stage != "ready" || capture.Artifacts == nil {
		return fail("the memory capture is not ready", ErrSuspension)
	}
	if err := r.snapshots.Verify(ctx, item.Source, *capture.Artifacts); err != nil {
		return fail("verify the captured memory", err)
	}
	if item.Stage == "captured" {
		proof, err := r.snapshots.Terminate(ctx, item.Source, *capture.Artifacts)
		if err != nil {
			return fail("stop the source", err)
		}
		if err := r.publishRetiredLaunch(ctx, item.Source.ID, proof, actor, true); err != nil {
			return fail("record the retired source", err)
		}
		item.Stage, item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "checkpointing", "", "", time.Now().UTC()
		if err := r.saveSuspension(ctx, item); err != nil {
			return item, err
		}
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if err := r.restoreInactive(ctx, machine); err != nil {
		return fail("confirm the source is inactive", err)
	}

	generation := SavedGeneration{ID: item.ID, Machine: item.Machine, SourceID: item.Source.ID, Artifacts: *capture.Artifacts, CreatedAt: time.Now().UTC()}
	if item.Source.Plan.StorageLayout == nil {
		checkpoint, err := r.checkpointSuspensionRootLocked(ctx, machine, item.CheckpointRequestID, actor, item.ID)
		if err != nil {
			return fail("checkpoint the root disk", err)
		}
		if checkpoint.Root != item.Source.Plan.Root || checkpoint.Machine != item.Machine {
			return fail("the root checkpoint does not match the source", ErrSuspension)
		}
		generation.Checkpoint = checkpoint
	} else {
		disks, err := r.checkpointStorageLocked(ctx, machine, DiskGenerationRequest{RequestID: item.CheckpointRequestID, LayoutID: item.Source.Plan.StorageLayout.ID}, actor, item.ID)
		if err != nil {
			return fail("checkpoint the storage disks", err)
		}
		generation.Disks = &disks
		if !generationMatchesLaunch(generation, item.Source.Plan) {
			return fail("the disk generation does not match the source", ErrSuspension)
		}
	}
	if err := r.snapshots.Verify(ctx, item.Source, *capture.Artifacts); err != nil {
		return fail("verify the captured memory after the checkpoint", err)
	}
	if err := validateSavedGeneration(generation); err != nil {
		return fail("validate the saved generation", err)
	}
	item.Generation, item.Stage, item.ErrorCode, item.ErrorDetail, item.UpdatedAt = &generation, "ready", "", "", time.Now().UTC()
	if err := r.publishSavedGeneration(ctx, item, generation); err != nil {
		return item, err
	}
	return item, nil
}

func (r *Registry) publishSavedGeneration(ctx context.Context, item MachineSuspension, generation SavedGeneration) error {
	if validateSuspension(item) != nil || validateSavedGeneration(generation) != nil || !reflect.DeepEqual(item.Generation, &generation) {
		return ErrSuspension
	}

	var checkpointID, disksID any
	if generation.Disks != nil {
		current, err := r.diskGeneration(ctx, generation.Disks.ID)
		source, sourceErr := r.launchAttempt(ctx, item.Source.ID)
		if err != nil || sourceErr != nil || !reflect.DeepEqual(current, *generation.Disks) || !reflect.DeepEqual(source.Plan, item.Source.Plan) {
			return errors.Join(ErrSuspension, err, sourceErr)
		}
		disksID = current.ID
	} else {
		checkpointID = generation.Checkpoint.ID
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	raw, err := json.Marshal(generation)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO saved_generations(id,machine_id,checkpoint_id,disk_generation_id,capture_id,record) VALUES(?,?,?,?,?,?)", item.ID, item.Machine.ID, checkpointID, disksID, item.CaptureID, raw); err != nil {
		return err
	}
	raw, err = json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE machine_suspensions SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Registry) preparationBusy(ctx context.Context, machine string) error {
	if err := r.captureRestoreBusy(ctx, machine); err != nil {
		return err
	}
	if err := r.restoreMachineCancellationBusy(ctx, machine); err != nil {
		return err
	}
	if err := r.destructionBusy(ctx, machine); err != nil {
		return err
	}
	return r.suspensionBusy(ctx, machine, "")
}

// Admission derives capture debt from durable allocations. It is never accepted
// from a peer or stored as a second copy in a launch receipt.
func (r *Registry) snapshotReservations(ctx context.Context, attempts []LaunchAttempt) ([]LaunchAttempt, error) {
	result := append([]LaunchAttempt(nil), attempts...)
	rows, err := r.db.QueryContext(ctx, "SELECT record FROM machine_suspensions WHERE stage IN ('capturing','captured','abandoning','abandoned')")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		var item MachineSuspension
		if json.Unmarshal(raw, &item) != nil || validateSuspension(item) != nil {
			return nil, ErrSuspension
		}
		for i := range result {
			if result[i].ID == item.Source.ID && !launchTerminal(result[i].Stage) {
				result[i].SnapshotReservationBytes = uint64(item.Machine.Spec.MemoryMiB) << 20
			}
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return r.resumeReservations(ctx, result)
}
func (r *Registry) admitLaunch(ctx context.Context, spec MachineSpec, attempts []LaunchAttempt) (string, error) {
	reservations, err := r.snapshotReservations(ctx, attempts)
	if err != nil {
		return "", err
	}
	return r.launcher.Admit(ctx, spec, reservations)
}
func (r *Registry) captureReservations(ctx context.Context) ([]LaunchAttempt, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	all, err := r.Launches(ctx)
	if err != nil {
		return nil, err
	}
	return r.snapshotReservations(ctx, activeLaunches(all))
}

// activeLaunches keeps the attempts that can still hold memory. A terminal
// attempt's unit has exited, so counting it would commit its full limit again.
func activeLaunches(all []LaunchAttempt) []LaunchAttempt {
	active := []LaunchAttempt{}
	for _, item := range all {
		if !launchTerminal(item.Stage) {
			active = append(active, item)
		}
	}
	return active
}

// AbandonSuspension resumes only the original live source before paired capture
// advances to termination. Uncertain private files stay retained and cannot be
// published later. Expanded memory debt stays reserved until that boot exits.
func (r *Registry) AbandonSuspension(ctx context.Context, id string, actor uint32) (MachineSuspension, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	selected, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", id))
	if err != nil || selected.ActorUID != actor {
		return selected, errors.Join(ErrSuspension, err)
	}
	finish, err := r.beginMachineState(ctx, selected.Machine.ID)
	if err != nil {
		return selected, err
	}
	defer finish()
	item, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", id))
	if err != nil || item.ActorUID != actor {
		return item, errors.Join(ErrSuspension, err)
	}
	if item.Stage == "abandoned" {
		return item, nil
	}
	if err := r.destructionBusy(ctx, item.Machine.ID); err != nil {
		return item, err
	}
	if item.Stage != "capturing" && item.Stage != "abandoning" {
		return item, ErrSuspension
	}
	if err := r.suspensionBusy(ctx, item.Machine.ID, item.ID); err != nil {
		return item, err
	}
	if item.Stage != "abandoning" {
		item.Stage, item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "abandoning", "", "", time.Now().UTC()
		if err := r.saveSuspension(ctx, item); err != nil {
			return item, err
		}
	}
	if err := r.snapshots.ResumeSource(ctx, item.Source); err != nil {
		return item, err
	}
	item.Stage, item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "abandoned", "", "", time.Now().UTC()
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE machine_suspension_allocations SET state='released' WHERE machine_id=? AND suspension_id=? AND state='held'", item.Machine.ID, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return item, err
	}
	result, err = tx.ExecContext(ctx, "UPDATE machine_suspensions SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return item, err
	}
	return item, tx.Commit()
}
