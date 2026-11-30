package machined

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"
)

func launchUnitName(a LaunchAttempt) string {
	return "forge-vm-" + a.MachineID + "-" + a.ID + ".service"
}

// The cold owner publishes this exact minimal plan before preparing resources.
// It cannot have emitted a VMM unit or jail until a full plan is committed.
func unpreparedColdAttempt(a LaunchAttempt) bool {
	if a.Mode != machineMode || !launchTerminal(a.Stage) || !importIDPattern.MatchString(a.ID) || !importIDPattern.MatchString(a.MachineID) || !bootIDPattern.MatchString(a.HostBootID) || !reflect.DeepEqual(a.Process, LaunchObservation{}) {
		return false
	}
	expected := LaunchReview{ReviewID: a.ID, MachineID: a.MachineID, Spec: a.Plan.Spec}
	return reflect.DeepEqual(expected, a.Plan)
}

const processRetirementColumns = "id,reservation_id,machine_id,actor_uid,request_id,stage,record"

// ProcessRetirementProof records a checked kernel boundary, not a promise that
// an administrator cannot later start a process outside Forge.
type ProcessRetirementProof struct {
	AttemptID         string    `json:"attempt_id" yaml:"attempt_id"`
	MachineID         string    `json:"machine_id" yaml:"machine_id"`
	AttemptHostBootID string    `json:"attempt_host_boot_id" yaml:"attempt_host_boot_id"`
	HostBootID        string    `json:"host_boot_id" yaml:"host_boot_id"`
	UnitName          string    `json:"unit_name" yaml:"unit_name"`
	UnitState         string    `json:"unit_state" yaml:"unit_state"`
	CgroupState       string    `json:"cgroup_state" yaml:"cgroup_state"`
	ObservedAt        time.Time `json:"observed_at" yaml:"observed_at"`
}

// MachineProcessRetirement is destruction's first irreversible phase. Inactive
// means all retained VMM generations were checked, not that resources were freed.
type MachineProcessRetirement struct {
	ID            string                   `json:"id" yaml:"id"`
	ReservationID string                   `json:"reservation_id" yaml:"reservation_id"`
	MachineID     string                   `json:"machine_id" yaml:"machine_id"`
	ActorUID      uint32                   `json:"actor_uid" yaml:"actor_uid"`
	RequestID     string                   `json:"request_id" yaml:"request_id"`
	Force         bool                     `json:"force" yaml:"force"`
	Stage         string                   `json:"stage" yaml:"stage"`
	Proofs        []ProcessRetirementProof `json:"proofs" yaml:"proofs"`
	ErrorCode     string                   `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt     time.Time                `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time                `json:"updated_at" yaml:"updated_at"`
}

func validateProcessRetirementProof(p ProcessRetirementProof) error {
	if !importIDPattern.MatchString(p.AttemptID) || !importIDPattern.MatchString(p.MachineID) || !bootIDPattern.MatchString(p.AttemptHostBootID) || !bootIDPattern.MatchString(p.HostBootID) || p.UnitName != "forge-vm-"+p.MachineID+"-"+p.AttemptID+".service" || p.UnitState != "absent" && p.UnitState != "inactive" || p.CgroupState != "absent" && p.CgroupState != "empty" || p.ObservedAt.IsZero() {
		return ErrMachineDestruction
	}
	return nil
}

func validateProcessRetirement(item MachineProcessRetirement) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.ReservationID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "stopping" && item.Stage != "inactive" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || item.ErrorCode != "" && item.ErrorCode != "process-retirement-incomplete" {
		return ErrMachineDestruction
	}
	for i, p := range item.Proofs {
		if validateProcessRetirementProof(p) != nil || p.MachineID != item.MachineID || i > 0 && item.Proofs[i-1].AttemptID >= p.AttemptID {
			return ErrMachineDestruction
		}
	}
	return nil
}

func scanProcessRetirement(row interface{ Scan(...any) error }) (MachineProcessRetirement, error) {
	var item MachineProcessRetirement
	var id, reservation, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &reservation, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateProcessRetirement(item) != nil || item.ID != id || item.ReservationID != reservation || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (r *Registry) ProcessRetirements(ctx context.Context) ([]MachineProcessRetirement, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineProcessRetirement{}
	for rows.Next() {
		item, err := scanProcessRetirement(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) reserveProcessRetirement(ctx context.Context, reservation, request string, actor uint32, force bool) (MachineProcessRetirement, MachineDestructionReservation, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	var item MachineProcessRetirement
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", reservation))
	if err != nil || held.Stage != "held" || !importIDPattern.MatchString(request) {
		return item, held, errors.Join(ErrMachineDestruction, err)
	}
	if err := r.cancelledDestructionStage(ctx, held, request, actor); err != nil {
		return item, held, err
	}
	if cancellation, err := r.machineRestoreCancellation(ctx, held.Machine.ID); err != nil || cancellation != nil && cancellation.Force != force {
		return item, held, ErrRestoreCancellation
	}
	transferred, err := r.stateRetirement(ctx, held.Machine.ID)
	if err != nil {
		return item, held, err
	}
	if transferred != nil {
		if transferred.ReservationID != held.ID {
			return item, held, ErrMachineDestruction
		}
		if err := r.verifyStateRetirement(ctx, *transferred); err != nil {
			return item, held, err
		}
	} else if err := r.suspensionBusy(ctx, held.Machine.ID, ""); err != nil {
		return item, held, err
	}
	item, err = scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.ReservationID != reservation || item.MachineID != held.Machine.ID || item.Force != force {
			return item, held, ErrMachineDestruction
		}
		for _, proof := range item.Proofs {
			if !slices.Contains(held.AttemptIDs, proof.AttemptID) {
				return item, held, ErrMachineDestruction
			}
		}
		if item.Stage == "inactive" && len(item.Proofs) != len(held.AttemptIDs) {
			return item, held, ErrMachineDestruction
		}
		return item, held, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, held, err
	}
	if _, err := r.retirementAttempts(ctx, held); err != nil {
		return item, held, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, held, err
	}
	now := time.Now().UTC()
	item = MachineProcessRetirement{ID: id, ReservationID: held.ID, MachineID: held.Machine.ID, ActorUID: actor, RequestID: request, Force: force, Stage: "stopping", Proofs: []ProcessRetirementProof{}, CreatedAt: now, UpdatedAt: now}
	data, err := json.Marshal(item)
	if err != nil {
		return item, held, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO machine_process_retirements(id,reservation_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", item.ID, held.ID, item.MachineID, actor, request, item.Stage, data)
	return item, held, err
}

// Called under launchMu. All generations must match the reservation, including
// terminal attempts: a stopped journal row alone is insufficient for cleanup.
func (r *Registry) retirementAttempts(ctx context.Context, held MachineDestructionReservation) ([]LaunchAttempt, error) {
	machine, err := r.Machine(ctx, held.Machine.ID)
	if err != nil || machine != held.Machine || r.guestStreams[machine.ID] != 0 {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	volumes, err := r.dataVolumes(ctx, machine.ID)
	if err != nil || !reflect.DeepEqual(volumes, held.DataVolumes) {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	generations, err := r.diskGenerations(ctx, machine.ID)
	if err != nil || !reflect.DeepEqual(generations, held.DiskGenerations) {
		return nil, errors.Join(ErrMachineDestruction, err)
	}
	all, err := r.Launches(ctx)
	if err != nil {
		return nil, err
	}
	attempts := []LaunchAttempt{}
	ids := []string{}
	for _, a := range all {
		if a.MachineID != machine.ID {
			continue
		}
		if a.Plan.Spec != machine.Spec || r.preparations[a.ID] != nil {
			return nil, ErrMachineDestruction
		}
		attempts = append(attempts, a)
		ids = append(ids, a.ID)
	}
	if !slices.Equal(ids, held.AttemptIDs) {
		return nil, ErrMachineDestruction
	}
	return attempts, nil
}

func (r *Registry) saveProcessRetirement(ctx context.Context, item MachineProcessRetirement) error {
	if err := validateProcessRetirement(item); err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_process_retirements SET stage=?,record=? WHERE id=?", item.Stage, data, item.ID)
	return diskJournalResult(result, err)
}

// RetireMachineProcesses commits irreversible intent before native stops. It
// never holds launchMu while waiting for the kernel. Replays recheck inactivity
// and retain the first successful proof. No files, disks or names are deleted.
func (r *Registry) RetireMachineProcesses(ctx context.Context, reservation, request string, actor uint32, force bool) (MachineProcessRetirement, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.retireMachineProcessesLocked(ctx, reservation, request, actor, force)
}

// Caller holds destructionMu; resource-specific locks remain owned here.
func (r *Registry) retireMachineProcessesLocked(ctx context.Context, reservation, request string, actor uint32, force bool) (MachineProcessRetirement, error) {
	stateContext := ctx
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	item, held, err := r.reserveProcessRetirement(ctx, reservation, request, actor, force)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (MachineProcessRetirement, error) {
		item.ErrorCode, item.UpdatedAt = "process-retirement-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrMachineDestruction, cause, r.saveProcessRetirement(cleanup, item))
	}
	r.launchMu.Lock()
	attempts, err := r.retirementAttempts(ctx, held)
	r.launchMu.Unlock()
	if err != nil {
		return fail(err)
	}
	for _, attempt := range attempts {
		proof, err := r.launcher.Retire(ctx, attempt, item.Force)
		if err != nil {
			return fail(err)
		}
		if validateProcessRetirementProof(proof) != nil || proof.AttemptID != attempt.ID || proof.MachineID != item.MachineID || proof.AttemptHostBootID != attempt.HostBootID || proof.UnitName != launchUnitName(attempt) {
			return fail(ErrMachineDestruction)
		}
		if err := r.publishRetiredLaunch(ctx, attempt.ID, proof, actor, force); err != nil {
			return fail(err)
		}
		if !slices.ContainsFunc(item.Proofs, func(p ProcessRetirementProof) bool { return p.AttemptID == attempt.ID }) {
			item.Proofs = append(item.Proofs, proof)
			slices.SortFunc(item.Proofs, func(a, b ProcessRetirementProof) int { return cmp.Compare(a.AttemptID, b.AttemptID) })
			item.UpdatedAt = time.Now().UTC()
			if err := r.saveProcessRetirement(ctx, item); err != nil {
				return fail(err)
			}
		}
	}
	if item.Stage != "inactive" || item.ErrorCode != "" {
		item.Stage, item.ErrorCode, item.UpdatedAt = "inactive", "", time.Now().UTC()
		if err := r.saveProcessRetirement(ctx, item); err != nil {
			return fail(err)
		}
	}
	if err := r.settleRetiringState(stateContext, item.ID); err != nil {
		return item, err
	}
	return item, nil
}
