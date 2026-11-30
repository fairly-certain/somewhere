package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"
)

const stateRetirementColumns = "reservation_id,machine_id,suspension_id,stage,record"
const stateRetirementCapability = "retained-state-destruction"

type stateRecordBinding struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
}

// A destruction reservation revokes future execution. This separate receipt
// transfers unresolved saved state without rewriting capture or resume history.
// Inactive additionally requires positive native consumer and file-graph checks.
type machineStateRetirement struct {
	ErrorCode             string               `json:"error_code,omitempty"`
	ReservationID         string               `json:"reservation_id"`
	MachineID             string               `json:"machine_id"`
	SuspensionID          string               `json:"suspension_id"`
	Stage                 string               `json:"stage"`
	Records               []stateRecordBinding `json:"records"`
	CheckpointID          string               `json:"checkpoint_id,omitempty"`
	CheckpointInputSHA256 string               `json:"checkpoint_input_sha256,omitempty"`
	ProcessRetirementID   string               `json:"process_retirement_id,omitempty"`
	CreatedAt             time.Time            `json:"created_at"`
	UpdatedAt             time.Time            `json:"updated_at"`
}

func validateStateRetirement(item machineStateRetirement) error {
	for _, id := range []string{item.ReservationID, item.MachineID, item.SuspensionID} {
		if !importIDPattern.MatchString(id) {
			return ErrMachineDestruction
		}
	}
	if item.Stage != "held" && item.Stage != "inactive" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || len(item.Records) == 0 || (item.Stage == "inactive") != (item.ProcessRetirementID != "") || item.ProcessRetirementID != "" && !importIDPattern.MatchString(item.ProcessRetirementID) {
		return ErrMachineDestruction
	}
	if item.CheckpointID != "" && (!importIDPattern.MatchString(item.CheckpointID) || !artifactDigestPattern.MatchString(item.CheckpointInputSHA256)) || item.CheckpointID == "" && item.CheckpointInputSHA256 != "" {
		return ErrMachineDestruction
	}
	if item.ErrorCode != "" && item.ErrorCode != "saved-state-retirement-incomplete" || item.Stage == "inactive" && item.ErrorCode != "" {
		return ErrMachineDestruction
	}
	previous := ""
	for _, b := range item.Records {
		switch b.Kind {
		case "suspension", "capture", "generation", "resume", "authority":
		default:
			return ErrMachineDestruction
		}
		key := b.Kind + ":" + b.ID
		if key <= previous || !importIDPattern.MatchString(b.ID) || !artifactDigestPattern.MatchString(b.SHA256) {
			return ErrMachineDestruction
		}
		previous = key
	}
	return nil
}

func scanStateRetirement(row interface{ Scan(...any) error }) (machineStateRetirement, error) {
	var item machineStateRetirement
	var reservation, machine, suspension, stage string
	var raw []byte
	if err := row.Scan(&reservation, &machine, &suspension, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateStateRetirement(item) != nil || item.ReservationID != reservation || item.MachineID != machine || item.SuspensionID != suspension || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (r *Registry) stateRetirement(ctx context.Context, machine string) (*machineStateRetirement, error) {
	item, err := scanStateRetirement(r.db.QueryRowContext(ctx, "SELECT "+stateRetirementColumns+" FROM machine_state_retirements WHERE machine_id=?", machine))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// Fingerprints bind every immutable state journal, including the irreversible
// execution grant. Launch observations can advance to stopped independently.
func (r *Registry) stateRecordBindings(ctx context.Context, machine string) ([]stateRecordBinding, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT 'suspension',id,record FROM machine_suspensions WHERE machine_id=?
 UNION ALL SELECT 'capture',id,record FROM memory_captures WHERE machine_id=?
 UNION ALL SELECT 'generation',id,record FROM saved_generations WHERE machine_id=?
 UNION ALL SELECT 'resume',id,record FROM machine_resumes WHERE machine_id=?
 UNION ALL SELECT 'authority',a.generation_id,a.process FROM machine_resume_authorities a JOIN machine_resumes r ON r.id=a.resume_id WHERE r.machine_id=?
 ORDER BY 1,2`, machine, machine, machine, machine, machine)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []stateRecordBinding{}
	for rows.Next() {
		var item stateRecordBinding
		var raw []byte
		if err := rows.Scan(&item.Kind, &item.ID, &raw); err != nil {
			return nil, err
		}
		item.SHA256 = digest(raw)
		result = append(result, item)
	}
	return result, rows.Err()
}

func (r *Registry) verifyStateRetirement(ctx context.Context, item machineStateRetirement) error {
	if validateStateRetirement(item) != nil {
		return ErrMachineDestruction
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", item.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine.ID != item.MachineID {
		return errors.Join(ErrMachineDestruction, err)
	}
	var suspension, state string
	if err := r.db.QueryRowContext(ctx, "SELECT suspension_id,state FROM machine_suspension_allocations WHERE machine_id=?", item.MachineID).Scan(&suspension, &state); err != nil {
		return err
	}
	expected := "held"
	if item.Stage == "inactive" {
		expected = "released"
	}
	if suspension != item.SuspensionID || state != expected {
		return ErrMachineDestruction
	}
	bindings, err := r.stateRecordBindings(ctx, item.MachineID)
	if err != nil || !slices.Equal(bindings, item.Records) {
		return errors.Join(ErrMachineDestruction, err)
	}
	return nil
}

func checkpointInputDigest(item RootCheckpoint) string {
	item.Stage, item.SnapshotGUID, item.ErrorCode, item.UpdatedAt = "planned", "", "", item.CreatedAt
	raw, _ := json.Marshal(item)
	return digest(raw)
}

// Admission locks and the machine state owner are held. Foreign pending disk
// work remains a conflict. Only this suspension's exact checkpoint may transfer.
func (r *Registry) retiringState(ctx context.Context, machine string) (*machineStateRetirement, error) {
	var suspension string
	err := r.db.QueryRowContext(ctx, "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine).Scan(&suspension)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	op, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", suspension))
	if err != nil || op.Machine.ID != machine || op.Stage == "abandoned" {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	current, err := r.Machine(ctx, machine)
	if err != nil || current != op.Machine {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	root, err := r.rootDisk(ctx, machine)
	if err != nil || root == nil || *root != op.Source.Plan.Root {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	if _, err := r.memoryResourcesForState(ctx, machine, suspension); err != nil {
		return nil, err
	}
	if err := r.storageCleanupRetention(ctx, StorageCleanupPlan{Machine: op.Machine}); err != nil {
		return nil, err
	}
	if err := r.machineWorkBusy(ctx, machine, suspension); err != nil {
		return nil, err
	}
	if err := r.rootRestoreBusy(ctx, machine); err != nil {
		return nil, err
	}
	item := &machineStateRetirement{MachineID: machine, SuspensionID: suspension, Stage: "held"}
	checkpoints, err := r.RootCheckpoints(ctx)
	if err != nil {
		return nil, err
	}
	for _, cp := range checkpoints {
		if cp.Machine.ID != machine || cp.Stage != "planned" {
			continue
		}
		if item.CheckpointID != "" || op.Stage != "checkpointing" || cp.ActorUID != op.ActorUID || cp.RequestID != op.CheckpointRequestID || cp.Root != op.Source.Plan.Root || cp.Machine != op.Machine {
			return nil, ErrMachineDestruction
		}
		item.CheckpointID, item.CheckpointInputSHA256 = cp.ID, checkpointInputDigest(cp)
	}
	item.Records, err = r.stateRecordBindings(ctx, machine)
	return item, err
}

func (r *Registry) retiringResumeAuthority(ctx context.Context, item MachineResume, a LaunchAttempt, g SavedGeneration) error {
	var resume, attempt string
	var raw []byte
	err := r.db.QueryRowContext(ctx, "SELECT resume_id,attempt_id,process FROM machine_resume_authorities WHERE generation_id=?", item.GenerationID).Scan(&resume, &attempt, &raw)
	needs := item.Stage == "executing" || item.Stage == "ready"
	if errors.Is(err, sql.ErrNoRows) && !needs {
		return nil
	}
	if err != nil {
		return err
	}
	var process LaunchObservation
	if !needs || resume != item.ID || attempt != a.ID || json.Unmarshal(raw, &process) != nil || process.PID == 0 || !importIDPattern.MatchString(process.InvocationID) || process.GuestBootID != g.Artifacts.Compatibility.GuestBootID || a.Process.InvocationID != process.InvocationID || a.Process.GuestBootID != process.GuestBootID || a.Process.PID != 0 && a.Process.PID != process.PID {
		return ErrResume
	}
	return nil
}

// Source and consumer units have been retired. Completing the exact previously
// planned disk checkpoint adopts a lost native reply through its existing owner.
// It never creates a new checkpoint request or publishes a RAM generation.
func (r *Registry) finishRetiringCheckpoint(ctx context.Context, item machineStateRetirement) error {
	if item.CheckpointID == "" {
		return nil
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	cp, err := r.rootCheckpoint(ctx, item.CheckpointID)
	if err != nil || checkpointInputDigest(cp) != item.CheckpointInputSHA256 {
		return errors.Join(ErrMachineDestruction, err)
	}
	if err := r.restoreInactive(ctx, item.MachineID); err != nil {
		return err
	}
	return r.completeCheckpoint(ctx, &cp)
}

// Native Review proves every consumer's unit, cgroup and numeric identity idle
// and checks the full producer graph. Only then can the held RAM allocation
// release. The later cleanup owner repeats the check before actual deletion.
func (r *Registry) settleRetiringState(ctx context.Context, retirement string) error {
	ctx, cancel := context.WithTimeout(ctx, memoryCleanupTimeout)
	defer cancel()
	process, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE id=?", retirement))
	if err != nil || process.Stage != "inactive" || process.ErrorCode != "" {
		return errors.Join(ErrMachineDestruction, err)
	}
	item, err := r.stateRetirement(ctx, process.MachineID)
	if err != nil || item == nil {
		return err
	}
	if item.ReservationID != process.ReservationID {
		return ErrMachineDestruction
	}
	if err := r.verifyStateRetirement(ctx, *item); err != nil {
		return err
	}
	fail := func(cause error) error {
		item.ErrorCode, item.UpdatedAt = "saved-state-retirement-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		raw, err := json.Marshal(item)
		if err != nil {
			return errors.Join(cause, err)
		}
		result, err := r.db.ExecContext(cleanup, "UPDATE machine_state_retirements SET record=? WHERE reservation_id=? AND stage='held'", raw, item.ReservationID)
		return errors.Join(ErrMachineDestruction, cause, diskJournalResult(result, err))
	}
	if item.Stage == "inactive" {
		if item.ProcessRetirementID != process.ID {
			return ErrMachineDestruction
		}
		return nil
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", process.ReservationID))
	if err != nil {
		return err
	}
	ids := []string{}
	for _, p := range process.Proofs {
		ids = append(ids, p.AttemptID)
	}
	if !slices.Equal(ids, held.AttemptIDs) {
		return ErrMachineDestruction
	}
	if err := r.finishRetiringCheckpoint(ctx, *item); err != nil {
		return fail(err)
	}
	resources, err := r.memoryResourcesForState(ctx, item.MachineID, item.SuspensionID)
	if err != nil {
		return fail(err)
	}
	if _, err := r.memoryFiles.Review(ctx, resources); err != nil {
		return fail(err)
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if err := r.verifyStateRetirement(ctx, *item); err != nil {
		return err
	}
	attempts, err := r.retirementAttempts(ctx, held)
	if err != nil || !reflect.DeepEqual(attempts, resources.Attempts) {
		return errors.Join(ErrMachineDestruction, err)
	}
	if err := r.publishStateInactive(ctx, *item, process.ID); err != nil {
		return fail(err)
	}
	return nil
}

func (r *Registry) publishStateInactive(ctx context.Context, item machineStateRetirement, process string) error {
	item.Stage, item.ProcessRetirementID, item.ErrorCode, item.UpdatedAt = "inactive", process, "", time.Now().UTC()
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE machine_state_retirements SET stage='inactive',record=? WHERE reservation_id=? AND stage='held'", raw, item.ReservationID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, "UPDATE machine_suspension_allocations SET state='released' WHERE machine_id=? AND suspension_id=? AND state='held'", item.MachineID, item.SuspensionID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}
