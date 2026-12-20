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

const resumeColumns = "id,machine_id,generation_id,attempt_id,actor_uid,request_id,stage,clock_required,record"

type MachineResume struct {
	ClockRequired bool           `json:"clock_required,omitempty" yaml:"clock_required,omitempty"`
	Clock         *ResumeClock   `json:"clock,omitempty" yaml:"clock,omitempty"`
	ID            string         `json:"id" yaml:"id"`
	MachineID     string         `json:"machine_id" yaml:"machine_id"`
	GenerationID  string         `json:"generation_id" yaml:"generation_id"`
	AttemptID     string         `json:"attempt_id" yaml:"attempt_id"`
	ActorUID      uint32         `json:"actor_uid" yaml:"actor_uid"`
	RequestID     string         `json:"request_id" yaml:"request_id"`
	Stage         string         `json:"stage" yaml:"stage"`
	Files         *ResumeFiles   `json:"files,omitempty" yaml:"files,omitempty"`
	Result        *LaunchAttempt `json:"result,omitempty" yaml:"result,omitempty"`
	ErrorCode     string         `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	// ErrorDetail names the step that refused and its cause. It may hold host
	// paths and digests; only the administration socket serves it.
	ErrorDetail string    `json:"error_detail,omitempty" yaml:"error_detail,omitempty"`
	CreatedAt   time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt   time.Time `json:"updated_at" yaml:"updated_at"`
}

func validateResume(item MachineResume) error {
	for _, id := range []string{item.ID, item.MachineID, item.GenerationID, item.AttemptID, item.RequestID} {
		if !importIDPattern.MatchString(id) {
			return ErrResume
		}
	}
	switch item.Stage {
	case "planned", "prepared", "activating", "loading", "loaded", "executing", "ready":
	default:
		return ErrResume
	}
	if item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || item.ErrorCode != "" && item.ErrorCode != "machine-resume-incomplete" || item.ErrorCode == "" && item.ErrorDetail != "" || refusalDetail(errors.New(item.ErrorDetail)) != item.ErrorDetail || item.Stage != "planned" && item.Files == nil || (item.Stage == "ready") != (item.Result != nil) {
		return ErrResume
	}
	if item.Files != nil && (validateResumeFileManifest(*item.Files) != nil || item.Files.GenerationID != item.GenerationID || item.Files.AttemptID != item.AttemptID) {
		return ErrResume
	}
	if item.Clock != nil && validateResumeClock(*item.Clock, item.AttemptID) != nil {
		return ErrResume
	}
	if item.Stage == "ready" && item.ClockRequired && item.Clock == nil {
		return ErrResume
	}
	if item.Result != nil && item.Clock != nil && item.Result.Process.GuestBootID != item.Clock.GuestBootID {
		return ErrResume
	}
	if item.Result != nil && (item.Result.ID != item.AttemptID || item.Result.MachineID != item.MachineID || item.Result.ResumeGenerationID != item.GenerationID || item.Result.Stage != "running" || item.Result.Desired != "running" || !item.Result.Process.ControlReady) {
		return ErrResume
	}
	return nil
}

func scanResume(row interface{ Scan(...any) error }) (MachineResume, error) {
	var item MachineResume
	var id, machine, generation, attempt, request, stage string
	var actor uint32
	var required bool
	var raw []byte
	if err := row.Scan(&id, &machine, &generation, &attempt, &actor, &request, &stage, &required, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateResume(item) != nil || item.ID != id || item.MachineID != machine || item.GenerationID != generation || item.AttemptID != attempt || item.ActorUID != actor || item.RequestID != request || item.Stage != stage || item.ClockRequired != required {
		return item, ErrResume
	}
	return item, nil
}
func (r *Registry) Resumes(ctx context.Context) ([]MachineResume, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+resumeColumns+" FROM machine_resumes ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []MachineResume{}
	for rows.Next() {
		item, err := scanResume(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
func (r *Registry) resumeGeneration(ctx context.Context, id string) (MachineSuspension, error) {
	item, err := scanSuspension(r.db.QueryRowContext(ctx, "SELECT "+suspensionColumns+" FROM machine_suspensions WHERE id=?", id))
	if err != nil {
		return item, err
	}
	if item.Stage != "ready" || item.Generation == nil {
		return item, ErrResume
	}
	var raw []byte
	var generation SavedGeneration
	var machine, capture string
	var checkpoint, disks sql.NullString
	if err := r.db.QueryRowContext(ctx, "SELECT machine_id,capture_id,checkpoint_id,disk_generation_id,record FROM saved_generations WHERE id=?", id).Scan(&machine, &capture, &checkpoint, &disks, &raw); err != nil {
		return item, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&generation) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || validateSavedGeneration(generation) != nil || !reflect.DeepEqual(item.Generation, &generation) || generation.Machine.ID != machine || generation.Artifacts.ID != capture || generation.ID != id {
		return item, ErrResume
	}

	if generation.Disks != nil {
		if checkpoint.Valid || !disks.Valid || disks.String != generation.Disks.ID {
			return item, ErrResume
		}
		current, err := r.diskGeneration(ctx, disks.String)
		source, sourceErr := r.launchAttempt(ctx, item.Source.ID)
		if err != nil || sourceErr != nil || !reflect.DeepEqual(current, *generation.Disks) || !reflect.DeepEqual(source.Plan, item.Source.Plan) {
			return item, errors.Join(ErrResume, err, sourceErr)
		}
	} else if disks.Valid || !checkpoint.Valid || checkpoint.String != generation.Checkpoint.ID {
		return item, ErrResume
	}
	return item, nil
}
func (r *Registry) reserveResume(ctx context.Context, machine, request string, actor uint32) (MachineResume, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	var item MachineResume
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return item, ErrResume
	}
	item, err := scanResume(r.db.QueryRowContext(ctx, "SELECT "+resumeColumns+" FROM machine_resumes WHERE actor_uid=? AND request_id=?", actor, request))
	// A request stays bound to its launch, so a released wake's request is not
	// reused: ResumeMachine refuses it and names its stopped launch.
	if err == nil {
		if item.MachineID != machine {
			return item, ErrResume
		}
		return item, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	var generation string
	if err := r.db.QueryRowContext(ctx, "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine).Scan(&generation); err != nil {
		return item, err
	}
	suspended, err := r.resumeGeneration(ctx, generation)
	if err != nil || suspended.Machine.ID != machine {
		return item, errors.Join(ErrResume, err)
	}
	// A different request cannot prepare resources for a generation already
	// bound to a consumer, including an uncertain process from an earlier boot.
	// A wake that a machine stop released before activation no longer binds
	// the generation: its launch is stopped and its unit was seen inactive.
	var stale *MachineResume
	if claim, err := scanResume(r.db.QueryRowContext(ctx, "SELECT "+resumeColumns+" FROM machine_resumes WHERE generation_id=?", generation)); err == nil {
		released, err := r.resumeReleased(ctx, claim)
		if err != nil || !released {
			return item, errors.Join(ErrResume, err)
		}
		stale = &claim
	} else if !errors.Is(err, sql.ErrNoRows) {
		return item, errors.Join(ErrResume, err)
	}
	if err := r.machineWorkBusy(ctx, machine, generation); err != nil {
		return item, err
	}
	if err := r.rootCheckpointBusy(ctx, machine); err != nil {
		return item, err
	}
	if err := r.restoreInactive(ctx, machine); err != nil {
		return item, err
	}
	if err := r.prepareResumeNetwork(ctx, suspended, actor); err != nil {
		return item, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	attemptID, err := newResourceID()
	if err != nil {
		return item, err
	}
	plan, err := r.reviewLaunchLocked(ctx, machine, attemptID)
	if err != nil {
		return item, err
	}
	attachment, err := r.reviewLaunchNetwork(ctx, plan)
	if err != nil {
		return item, err
	}
	bindLaunchNetwork(&plan, attachment)
	if !generationMatchesLaunch(*suspended.Generation, plan) || plan.Spec != suspended.Machine.Spec || canonicalLaunchJSON(plan.BootConfig) != canonicalLaunchJSON(suspended.Source.Plan.BootConfig) {
		return item, ErrResume
	}
	// The existing held suspension fences this machine during slow native
	// review. Only admission and publication need the global launch lock.
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if err := r.machineWorkBusy(ctx, machine, generation); err != nil {
		return item, err
	}
	all, err := r.unfinishedLaunches(ctx)
	if err != nil {
		return item, err
	}
	reservations := []LaunchAttempt{}
	for _, a := range all {
		if a.MachineID == machine && !launchTerminal(a.Stage) {
			return item, ErrResume
		}
		if !launchTerminal(a.Stage) {
			reservations = append(reservations, a)
		}
	}
	boot, err := r.admitLaunch(ctx, plan.Spec, reservations)
	if err != nil {
		return item, err
	}
	if boot != attachment.Topology.HostBootID {
		return item, ErrResume
	}
	now := time.Now().UTC()
	attempt := LaunchAttempt{ResumeGenerationID: generation, ID: attemptID, MachineID: machine, RequestID: request, ActorUID: actor, Mode: machineMode, Stage: "planned", Desired: "running", HostBootID: boot, Plan: plan, CreatedAt: now, UpdatedAt: now}
	item = MachineResume{ClockRequired: true, ID: id, MachineID: machine, GenerationID: generation, AttemptID: attemptID, ActorUID: actor, RequestID: request, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	layout, layoutSHA, err := r.launchStorageBinding(ctx, plan)
	if err != nil {
		return item, err
	}
	launchRaw, err := json.Marshal(attempt)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	if stale != nil {
		result, err := tx.ExecContext(ctx, "DELETE FROM machine_resumes WHERE id=? AND generation_id=? AND attempt_id=? AND stage=?", stale.ID, generation, stale.AttemptID, stale.Stage)
		if err := diskJournalResult(result, err); err != nil {
			return item, err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO launch_attempts(id,machine_id,root_id,actor_uid,request_id,stage,network_lease_id,record,storage_layout_id,storage_layout_sha256) VALUES(?,?,?,?,?,?,?,?,?,?)", attemptID, machine, plan.Root.ID, actor, request, attempt.Stage, attachment.Lease.ID, launchRaw, layout, layoutSHA); err != nil {
		return item, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_resumes(id,machine_id,generation_id,attempt_id,actor_uid,request_id,stage,clock_required,record) VALUES(?,?,?,?,?,?,?,?,?)", id, machine, generation, attemptID, actor, request, item.Stage, 1, raw); err != nil {
		return item, err
	}
	return item, tx.Commit()
}

// resumeReleased reports a wake whose launch a machine stop released before it
// activated. Such a wake no longer binds its request or its generation.
func (r *Registry) resumeReleased(ctx context.Context, item MachineResume) (bool, error) {
	attempt, err := r.launchAttempt(ctx, item.AttemptID)
	if err != nil {
		return false, err
	}
	return attempt.Stage == "stopped" && releasableWake(item, attempt), nil
}

func (r *Registry) persistResume(ctx context.Context, item MachineResume, attempt *LaunchAttempt, grant bool, release bool) error {
	if validateResume(item) != nil {
		return ErrResume
	}
	var layout, layoutSHA sql.NullString
	if attempt != nil {
		var err error
		layout, layoutSHA, err = r.launchStorageBinding(ctx, attempt.Plan)
		if err != nil {
			return err
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if attempt != nil {
		if attempt.ID != item.AttemptID || attempt.ResumeGenerationID != item.GenerationID || attempt.MachineID != item.MachineID {
			return ErrResume
		}
		raw, err := json.Marshal(attempt)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "UPDATE launch_attempts SET stage=?,record=? WHERE id=? AND storage_layout_id IS ? AND storage_layout_sha256 IS ?", attempt.Stage, raw, attempt.ID, layout, layoutSHA)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	if grant {
		if attempt == nil || item.Stage != "executing" || attempt.Process.PID == 0 || !importIDPattern.MatchString(attempt.Process.InvocationID) {
			return ErrResume
		}
		raw, err := json.Marshal(attempt.Process)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO machine_resume_authorities(generation_id,resume_id,attempt_id,process) VALUES(?,?,?,?)", item.GenerationID, item.ID, item.AttemptID, raw); err != nil {
			return err
		}
	}
	if release {
		if item.Stage != "ready" || item.Result == nil {
			return ErrResume
		}
		result, err := tx.ExecContext(ctx, "UPDATE machine_suspension_allocations SET state='released' WHERE machine_id=? AND suspension_id=? AND state='held'", item.MachineID, item.GenerationID)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE machine_resumes SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}
func (r *Registry) verifyResumeAuthority(ctx context.Context, item MachineResume, attempt LaunchAttempt) error {
	var operation, id string
	var raw []byte
	var process LaunchObservation
	if err := r.db.QueryRowContext(ctx, "SELECT resume_id,attempt_id,process FROM machine_resume_authorities WHERE generation_id=?", item.GenerationID).Scan(&operation, &id, &raw); err != nil {
		return err
	}
	if operation != item.ID || id != attempt.ID || json.Unmarshal(raw, &process) != nil || process.PID != attempt.Process.PID || process.InvocationID != attempt.Process.InvocationID || process.GuestBootID != attempt.Process.GuestBootID {
		return ErrResume
	}
	return nil
}
