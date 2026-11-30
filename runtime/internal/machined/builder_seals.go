package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var ErrBuilderSeal = errors.New("builder sealing reservation requires inspection or conflicts with active work")

const builderSealColumns = "id,machine_id,root_id,attempt_id,actor_uid,request_id,stage,record,COALESCE((SELECT record FROM builder_seal_storage WHERE reservation_id=builder_seal_reservations.id),'')"

// BuilderSealReservation excludes commands and new boots. A held reservation
// does not certify guest preparation, clean shutdown or application contents.
type BuilderSealReservation struct {
	Storage         SealStorageBinding `json:"storage,omitzero" yaml:"storage,omitempty"`
	ID              string             `json:"id" yaml:"id"`
	RequestID       string             `json:"request_id" yaml:"request_id"`
	ActorUID        uint32             `json:"actor_uid" yaml:"actor_uid"`
	Machine         Machine            `json:"machine" yaml:"machine"`
	Root            RootDisk           `json:"root" yaml:"root"`
	AttemptID       string             `json:"attempt_id" yaml:"attempt_id"`
	HostBootID      string             `json:"host_boot_id" yaml:"host_boot_id"`
	GuestBootID     string             `json:"guest_boot_id" yaml:"guest_boot_id"`
	InvocationID    string             `json:"invocation_id" yaml:"invocation_id"`
	Stage           string             `json:"stage" yaml:"stage"`
	AbandonActorUID uint32             `json:"abandon_actor_uid,omitempty" yaml:"abandon_actor_uid,omitempty"`
	CreatedAt       time.Time          `json:"created_at" yaml:"created_at"`
	UpdatedAt       time.Time          `json:"updated_at" yaml:"updated_at"`
}

func validateBuilderSeal(item BuilderSealReservation) error {
	if err := validateSealStorageBinding(item.Storage); err != nil {
		return err
	}
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || !importIDPattern.MatchString(item.Machine.ID) || item.Machine.Spec.Purpose != BaseBuilderPurpose || !importIDPattern.MatchString(item.Root.ID) || item.Root.MachineID != item.Machine.ID || item.Root.Stage != "ready" || !importIDPattern.MatchString(item.Root.StoreID) || !importIDPattern.MatchString(item.Root.TemplateID) || !validDiskGUID(item.Root.OriginGUID) || item.Root.CapacityBytes < 8<<30 || item.Root.CapacityBytes > 65536<<30 || !validDiskGUID(item.Root.GUID) || item.Root.CapacityBytes != int64(item.Machine.Spec.DiskGiB)<<30 || !importIDPattern.MatchString(item.AttemptID) || !bootIDPattern.MatchString(item.HostBootID) || !bootIDPattern.MatchString(item.GuestBootID) || !importIDPattern.MatchString(item.InvocationID) || item.Stage != "held" && item.Stage != "abandoned" {
		return ErrBuilderSeal
	}
	return nil
}

func scanBuilderSeal(row interface{ Scan(...any) error }) (BuilderSealReservation, error) {
	var item BuilderSealReservation
	var id, machine, root, attempt, request, stage string
	var actor uint32
	var data, storage []byte
	if err := row.Scan(&id, &machine, &root, &attempt, &actor, &request, &stage, &data, &storage); err != nil {
		return item, err
	}
	if err := json.Unmarshal(data, &item); err != nil {
		return item, err
	}
	if err := validateBuilderSeal(item); err != nil {
		return item, err
	}
	encoded, err := json.Marshal(item.Storage)
	if err != nil || len(storage) == 0 && item.Storage != (SealStorageBinding{}) || len(storage) != 0 && (item.Storage == (SealStorageBinding{}) || !bytes.Equal(encoded, storage)) {
		return item, ErrBuilderSeal
	}
	if item.ID != id || item.Machine.ID != machine || item.Root.ID != root || item.AttemptID != attempt || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrBuilderSeal
	}
	return item, nil
}

func (r *Registry) BuilderSealReservations(ctx context.Context) ([]BuilderSealReservation, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []BuilderSealReservation{}
	for rows.Next() {
		item, err := scanBuilderSeal(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

// Called under launchMu at every command and boot admission boundary.
func (r *Registry) builderSealBusy(ctx context.Context, id string) error {
	return r.machineWorkBusy(ctx, id, "")
}

func (r *Registry) machineWorkBusy(ctx context.Context, id, suspension string) error {
	if err := r.publicDataBusy(ctx, id); err != nil {
		return err
	}
	if err := r.publicBuildBusy(ctx, id); err != nil {
		return err
	}
	return r.machineBootBusy(ctx, id, suspension)
}

// Public work survives a cold stop. Its immutable root/layout profile and
// fixed command owner remain in force on the next boot. Checkpoint, restore
// and sealing owners still use machineWorkBusy to exclude unfinished builds.
func (r *Registry) machineBootBusy(ctx context.Context, id, suspension string) error {
	if err := r.builderStorageBusy(ctx, id); err != nil {
		return err
	}
	if err := r.generationCloneBusy(ctx, id); err != nil {
		return err
	}
	return r.machineWorkBusyWithCancellation(ctx, id, suspension, nil)
}

func (r *Registry) machineWorkBusyWithCancellation(ctx context.Context, id, suspension string, cancel *PortableRestoreCancellation) error {
	if err := r.suspensionBusy(ctx, id, suspension); err != nil {
		return err
	}
	if err := r.destructionBusy(ctx, id); err != nil {
		return err
	}
	if cancel == nil {
		if err := r.portableRestoreBusy(ctx, id); err != nil {
			return err
		}
	} else {
		checked, err := r.restorationDestructionPermit(ctx, id, cancel.RequestID, cancel.ActorUID)
		if err != nil || checked == nil || checked.ID != cancel.ID {
			return ErrRestoreCancellation
		}
	}
	if err := r.baseVerificationBusy(ctx, id); err != nil {
		return err
	}
	rows, err := r.db.QueryContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE machine_id=? ORDER BY id", id)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		item, err := scanBuilderSeal(rows)
		if err != nil {
			return err
		}
		if item.Stage == "held" {
			return ErrBuilderSeal
		}
	}
	return rows.Err()
}

// ReserveBuilderSeal commits exclusion and provenance without guest effects.
// It refuses opening as well as established command streams. Request replay
// retains the same boot even after it stops or the reservation is abandoned.
func (r *Registry) ReserveBuilderSeal(ctx context.Context, id, request string, actor uint32) (BuilderSealReservation, error) {
	return r.reserveBuilderSeal(ctx, id, request, "", actor)
}

// ReserveCompleteBuilderSeal freezes the explicitly expected complete layout.
func (r *Registry) ReserveCompleteBuilderSeal(ctx context.Context, id, request, layout string, actor uint32) (BuilderSealReservation, error) {
	if !importIDPattern.MatchString(layout) {
		return BuilderSealReservation{}, ErrBuilderSeal
	}
	return r.reserveBuilderSeal(ctx, id, request, layout, actor)
}

func (r *Registry) reserveBuilderSeal(ctx context.Context, id, request, layout string, actor uint32) (BuilderSealReservation, error) {
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(request) {
		return BuilderSealReservation{}, ErrBuilderSeal
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	previous, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if previous.Machine.ID != id || previous.Storage.LayoutID != layout {
			return previous, ErrBuilderSeal
		}
		return previous, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	if err := r.builderSealBusy(ctx, id); err != nil {
		return previous, err
	}
	if err := r.rootCheckpointBusy(ctx, id); err != nil {
		return previous, err
	}
	if r.guestStreams[id] != 0 {
		return previous, ErrBuilderSeal
	}
	var storage SealStorageBinding
	if layout == "" {
		if err := r.builderStorageSealAdmission(ctx, id); err != nil {
			return previous, err
		}
	} else {
		b, err := r.sealStorageBuilder(ctx, id, layout)
		if err != nil {
			return previous, err
		}
		storage = sealStorageBinding(*b)
	}
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return previous, err
	}
	root, err := r.rootDisk(ctx, id)
	if err != nil || root == nil {
		return previous, errors.Join(ErrBuilderSeal, err)
	}
	var attemptID, rootID, stage string
	if err := r.db.QueryRowContext(ctx, "SELECT id,root_id,stage FROM launch_attempts WHERE machine_id=? AND stage NOT IN ('stopped','exited','failed')", id).Scan(&attemptID, &rootID, &stage); err != nil {
		return previous, errors.Join(ErrBuilderSeal, err)
	}
	attempt, err := r.launchAttempt(ctx, attemptID)
	if err != nil {
		return previous, err
	}
	if stage != "running" || attempt.Stage != stage || attempt.Desired != "running" || attempt.MachineID != id || rootID != root.ID || attempt.Plan.Root != *root || attempt.Plan.Spec != machine.Spec || !attempt.Process.ControlReady {
		return previous, ErrBuilderSeal
	}
	sealID, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	item := BuilderSealReservation{Storage: storage, ID: sealID, RequestID: request, ActorUID: actor, Machine: machine, Root: *root, AttemptID: attempt.ID, HostBootID: attempt.HostBootID, GuestBootID: attempt.Process.GuestBootID, InvocationID: attempt.Process.InvocationID, Stage: "held", CreatedAt: now, UpdatedAt: now}
	if err := validateBuilderSeal(item); err != nil {
		return item, err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	if storage != (SealStorageBinding{}) {
		if layoutDigest(attempt.Plan.StorageLayout) != storage.LayoutSHA256 {
			return item, ErrBuilderSeal
		}
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO builder_seal_reservations(id,machine_id,root_id,attempt_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,'held',?)", item.ID, id, root.ID, attempt.ID, actor, request, data); err != nil {
		return item, err
	}
	if storage != (SealStorageBinding{}) {
		raw, err := json.Marshal(storage)
		if err != nil {
			return item, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO builder_seal_storage(reservation_id,builder_id,layout_id,record) VALUES(?,?,?,?)", item.ID, storage.BuilderID, storage.LayoutID, raw); err != nil {
			return item, err
		}
	}
	return item, tx.Commit()
}

// AbandonBuilderSeal releases only an incomplete reservation, after positive
// native inactivity and unchanged root lineage. It never starts or scrubs a VM.
func (r *Registry) AbandonBuilderSeal(ctx context.Context, id string, actor uint32) (BuilderSealReservation, error) {
	if !importIDPattern.MatchString(id) {
		return BuilderSealReservation{}, ErrBuilderSeal
	}
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	item, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", id))
	if err != nil || item.Stage == "abandoned" {
		return item, err
	}
	var captures int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM builder_seal_captures WHERE reservation_id=?", id).Scan(&captures); err != nil || captures != 0 {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	// The held row excludes new writers throughout these slow native checks.
	// Lifecycle stops on unrelated machines do not wait for launchMu here.
	attempt, err := r.launchAttempt(ctx, item.AttemptID)
	if err != nil {
		return item, err
	}
	if attempt.MachineID != item.Machine.ID || attempt.Plan.Root != item.Root || attempt.HostBootID != item.HostBootID || attempt.Process.GuestBootID != item.GuestBootID || attempt.Process.InvocationID != item.InvocationID || !launchTerminal(attempt.Stage) {
		return item, ErrBuilderSeal
	}
	observation, err := r.launcher.Observe(ctx, attempt)
	if err != nil || !observation.Inactive {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	machine, err := r.Machine(ctx, item.Machine.ID)
	if err != nil || machine != item.Machine {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	root, err := r.rootDisk(ctx, machine.ID)
	if err != nil || root == nil || *root != item.Root {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != item.Root.StoreID {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	if _, err := r.inspectRootLineage(ctx, machine, *store, *root); err != nil {
		return item, errors.Join(ErrBuilderSeal, err)
	}
	if item.Storage != (SealStorageBinding{}) {
		b, err := r.sealStorageBuilder(ctx, machine.ID, item.Storage.LayoutID)
		if err != nil || sealStorageBinding(*b) != item.Storage || layoutDigest(attempt.Plan.StorageLayout) != item.Storage.LayoutSHA256 {
			return item, errors.Join(ErrBuilderSeal, err)
		}
		if err := r.inspectSelectedStorage(ctx, *store, b.storage(), b.Data); err != nil {
			return item, err
		}
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if r.guestStreams[machine.ID] != 0 {
		return item, ErrBuilderSeal
	}
	item.Stage, item.AbandonActorUID, item.UpdatedAt = "abandoned", actor, time.Now().UTC()
	data, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE builder_seal_reservations SET stage=?,record=? WHERE id=? AND stage='held'", item.Stage, data, item.ID)
	return item, diskJournalResult(result, err)
}
