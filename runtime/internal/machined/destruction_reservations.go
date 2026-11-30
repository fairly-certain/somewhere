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

var ErrMachineDestruction = errors.New("machine destruction reservation conflicts with active work or requires inspection")

const destructionColumns = "id,machine_id,actor_uid,request_id,stage,record"

// MachineDestructionReservation excludes new writers without stopping a guest
// or deleting resources. Irreversible retirement permanently prevents abandonment.
type MachineDestructionReservation struct {
	DiskGenerations []DiskGeneration `json:"disk_generations,omitempty" yaml:"disk_generations,omitempty"`
	DataVolumes     []DataVolume     `json:"data_volumes,omitempty" yaml:"data_volumes,omitempty"`
	ID              string           `json:"id" yaml:"id"`
	RequestID       string           `json:"request_id" yaml:"request_id"`
	ActorUID        uint32           `json:"actor_uid" yaml:"actor_uid"`
	Machine         Machine          `json:"machine" yaml:"machine"`
	Root            *RootDisk        `json:"root,omitempty" yaml:"root,omitempty"`
	Identity        *HostIdentity    `json:"identity,omitempty" yaml:"identity,omitempty"`
	Lease           *NetworkLease    `json:"lease,omitempty" yaml:"lease,omitempty"`
	AttemptIDs      []string         `json:"attempt_ids" yaml:"attempt_ids"`
	Stage           string           `json:"stage" yaml:"stage"`
	AbandonActorUID uint32           `json:"abandon_actor_uid,omitempty" yaml:"abandon_actor_uid,omitempty"`
	CreatedAt       time.Time        `json:"created_at" yaml:"created_at"`
	UpdatedAt       time.Time        `json:"updated_at" yaml:"updated_at"`
}

func validateDestructionReservation(item MachineDestructionReservation) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || !importIDPattern.MatchString(item.Machine.ID) || item.Stage != "held" && item.Stage != "abandoned" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) || !slices.IsSorted(item.AttemptIDs) {
		return ErrMachineDestruction
	}
	for i, id := range item.AttemptIDs {
		if !importIDPattern.MatchString(id) || i > 0 && item.AttemptIDs[i-1] == id {
			return ErrMachineDestruction
		}
	}
	if err := validateMachineDataVolumes(item.Machine.ID, item.Root, item.DataVolumes); err != nil {
		return err
	}
	if err := validateMachineDiskGenerations(item.Machine, item.Root, item.DataVolumes, item.DiskGenerations); err != nil {
		return err
	}
	if item.Root != nil && (!importIDPattern.MatchString(item.Root.ID) || item.Root.MachineID != item.Machine.ID) || item.Identity != nil && item.Identity.MachineID != item.Machine.ID || item.Lease != nil && (!importIDPattern.MatchString(item.Lease.ID) || item.Lease.MachineID != item.Machine.ID || item.Lease.MAC != item.Machine.MAC) {
		return ErrMachineDestruction
	}
	return nil
}

func scanDestructionReservation(row interface{ Scan(...any) error }) (MachineDestructionReservation, error) {
	var item MachineDestructionReservation
	var id, machine, request, stage string
	var actor uint32
	var data []byte
	if err := row.Scan(&id, &machine, &actor, &request, &stage, &data); err != nil {
		return item, err
	}
	if err := json.Unmarshal(data, &item); err != nil {
		return item, err
	}
	if err := validateDestructionReservation(item); err != nil {
		return item, err
	}
	if item.ID != id || item.Machine.ID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (r *Registry) DestructionReservations(ctx context.Context) ([]MachineDestructionReservation, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineDestructionReservation{}
	for rows.Next() {
		item, err := scanDestructionReservation(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// Call under the admission lock of each resource owner. Reservation takes all
// those locks in canonical order before publishing the held row.
func (r *Registry) destructionBusy(ctx context.Context, machine string) error {
	_, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE machine_id=? AND stage='held'", machine))
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrMachineDestruction
}

// ReserveMachineDestruction publishes exclusion and a journal snapshot only.
// It accepts running guests so a later owner can stop them, but refuses streams
// and unfinished preparations. It does not certify the native resource graph.
func (r *Registry) ReserveMachineDestruction(ctx context.Context, machine, request string, actor uint32) (MachineDestructionReservation, error) {
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return MachineDestructionReservation{}, ErrMachineDestruction
	}
	finishPublicBuild, err := r.cancelPublicBuildOperation(ctx, machine)
	if err != nil {
		return MachineDestructionReservation{}, err
	}
	defer finishPublicBuild()
	finishClone, err := r.cancelGenerationCloneOperation(ctx, machine)
	if err != nil {
		return MachineDestructionReservation{}, err
	}
	defer finishClone()
	finishBuilder, err := r.cancelBuilderStorageOperation(ctx, machine)
	if err != nil {
		return MachineDestructionReservation{}, err
	}
	defer finishBuilder()
	finish, err := r.beginMachineState(ctx, machine)
	if err != nil {
		return MachineDestructionReservation{}, err
	}
	defer finish()
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	previous, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if previous.Machine.ID != machine {
			return previous, ErrMachineDestruction
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if err := r.generationRetirementBusy(ctx, machine); err != nil {
		return previous, err
	}
	// Destruction hands every frozen generation's snapshots to storage cleanup,
	// so a generation that can still be cloned must be retired first.
	if err := r.baseBackingRefusal(ctx, machine); err != nil {
		return previous, err
	}
	cancel, err := r.restorationDestructionPermit(ctx, machine, request, actor)
	if err != nil {
		return previous, err
	}
	transferred, err := r.retiringState(ctx, machine)
	if err != nil {
		return previous, err
	}
	if transferred == nil {
		if _, err := r.memoryCleanupResources(ctx, machine); err != nil {
			return previous, err
		}
		if err := r.machineWorkBusyWithCancellation(ctx, machine, "", cancel); err != nil {
			return previous, err
		}
		// Complete disk-generation intents are frozen below, including partial
		// native sets. They transfer to checked cleanup rather than requiring
		// another snapshot or a successful publication before destruction.
		if err := r.rootCheckpointInputsBusy(ctx, machine); err != nil {
			return previous, err
		}
	}
	if r.guestStreams[machine] != 0 {
		return previous, ErrMachineDestruction
	}
	var pending int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM portable_exports WHERE machine_id=? AND stage<>'ready'", machine).Scan(&pending); err != nil || pending != 0 {
		return previous, errors.Join(ErrMachineDestruction, err)
	}
	item, err := r.destructionSnapshot(ctx, machine, transferred)
	if err != nil {
		return previous, err
	}
	item.ID, err = newResourceID()
	if err != nil {
		return previous, err
	}
	item.RequestID, item.ActorUID, item.Stage = request, actor, "held"
	item.CreatedAt = time.Now().UTC()
	item.UpdatedAt = item.CreatedAt
	if err := validateDestructionReservation(item); err != nil {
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
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_destruction_reservations(id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?)", item.ID, machine, actor, request, item.Stage, data); err != nil {
		return item, err
	}
	if transferred != nil {
		transferred.ReservationID, transferred.CreatedAt, transferred.UpdatedAt = item.ID, item.CreatedAt, item.CreatedAt
		if err := validateStateRetirement(*transferred); err != nil {
			return item, err
		}
		raw, err := json.Marshal(transferred)
		if err != nil {
			return item, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO machine_state_retirements(reservation_id,machine_id,suspension_id,stage,record) VALUES(?,?,?,?,?)", item.ID, machine, transferred.SuspensionID, transferred.Stage, raw); err != nil {
			return item, err
		}
	}
	if err := bindCancellationDestruction(ctx, tx, cancel, item); err != nil {
		return item, err
	}
	return item, tx.Commit()
}

func (r *Registry) destructionSnapshot(ctx context.Context, machine string, transferred *machineStateRetirement) (MachineDestructionReservation, error) {
	item := MachineDestructionReservation{AttemptIDs: []string{}}
	var err error
	item.Machine, err = r.Machine(ctx, machine)
	if err != nil {
		return item, err
	}
	item.Root, err = r.rootDisk(ctx, machine)
	if err != nil {
		return item, err
	}
	item.DataVolumes, err = r.dataVolumes(ctx, machine)
	if err != nil {
		return item, err
	}
	item.DiskGenerations, err = r.diskGenerations(ctx, machine)
	if err != nil {
		return item, err
	}
	item.Identity, err = r.hostIdentity(ctx, machine)
	if err != nil {
		return item, err
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return item, err
	}
	for _, lease := range inventory.Leases {
		if lease.MachineID == machine {
			item.Lease = &lease
		}
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return item, err
	}
	for _, attempt := range attempts {
		if attempt.MachineID != machine {
			continue
		}
		if r.preparations[attempt.ID] != nil {
			return item, ErrMachineDestruction
		}
		if !launchTerminal(attempt.Stage) && (attempt.Stage != "running" || attempt.Desired != "running") && !r.cancelledRestoreStartingAttempt(ctx, attempt) && !r.generationCloneStartingAttempt(ctx, attempt) && !r.completeVerificationStartingAttempt(ctx, attempt) && !r.builderStorageStartingAttempt(ctx, attempt) {
			if transferred == nil || attempt.ResumeGenerationID != transferred.SuspensionID || attempt.Mode != machineMode {
				return item, ErrMachineDestruction
			}
			var bound int
			if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM machine_resumes WHERE attempt_id=? AND generation_id=? AND machine_id=? AND actor_uid=? AND request_id=?", attempt.ID, transferred.SuspensionID, machine, attempt.ActorUID, attempt.RequestID).Scan(&bound); err != nil || bound != 1 {
				return item, errors.Join(ErrMachineDestruction, err)
			}
		}
		item.AttemptIDs = append(item.AttemptIDs, attempt.ID)
	}
	slices.Sort(item.AttemptIDs)
	return item, nil
}

// AbandonMachineDestruction only releases preparation exclusion. Committed
// process retirement prevents abandonment, even before the first native effect.
func (r *Registry) AbandonMachineDestruction(ctx context.Context, id string, actor uint32) (MachineDestructionReservation, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	item, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", id))
	if err != nil || item.Stage == "abandoned" {
		return item, err
	}
	var started int
	if err := r.db.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM machine_process_retirements WHERE reservation_id=?)+(SELECT count(*) FROM machine_state_retirements WHERE reservation_id=?)+(SELECT count(*) FROM portable_restore_cancellations WHERE reservation_id=?)", id, id, id).Scan(&started); err != nil || started != 0 {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	machine, err := r.Machine(ctx, item.Machine.ID)
	if err != nil || !reflect.DeepEqual(machine, item.Machine) {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	item.Stage, item.AbandonActorUID, item.UpdatedAt = "abandoned", actor, time.Now().UTC()
	data, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE machine_destruction_reservations SET stage=?,record=? WHERE id=? AND stage='held'", item.Stage, data, id)
	return item, diskJournalResult(result, err)
}
