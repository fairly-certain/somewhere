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

var ErrBuilderCapture = errors.New("builder capture requires prepared guest, matching clean exit and clean filesystems; retain its exclusion and retry or inspect")

const builderCaptureColumns = "reservation_id,checkpoint_id,disk_generation_id,stage,record"

// BuilderSealCapture binds clean shutdown metadata to an immutable checkpoint.
// It does not certify application contents or publish an application-base head.
type BuilderSealCapture struct {
	Complete      *BuilderCompleteCapture `json:"complete,omitempty" yaml:"complete,omitempty"`
	ReservationID string                  `json:"reservation_id" yaml:"reservation_id"`
	CheckpointID  string                  `json:"checkpoint_id,omitempty" yaml:"checkpoint_id,omitempty"`
	Binding       GuestPreparationBinding `json:"binding" yaml:"binding"`
	Exit          ExitStatus              `json:"exit" yaml:"exit"`
	Filesystem    CleanRoot               `json:"filesystem,omitzero" yaml:"filesystem,omitempty"`
	ActorUID      uint32                  `json:"actor_uid" yaml:"actor_uid"`
	Stage         string                  `json:"stage" yaml:"stage"`
	CreatedAt     time.Time               `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time               `json:"updated_at" yaml:"updated_at"`
}

// BuilderCompleteCapture is a whole-layout certificate. Its generation cannot
// be consumed through standalone clone/export or root-only candidate APIs.
type BuilderCompleteCapture struct {
	GenerationID string         `json:"generation_id" yaml:"generation_id"`
	Storage      SealingStorage `json:"storage" yaml:"storage"`
	Filesystems  []CleanRoot    `json:"filesystems" yaml:"filesystems"`
}

func validateBuilderCapture(item BuilderSealCapture) error {
	b, e := item.Binding, item.Exit
	if !importIDPattern.MatchString(item.ReservationID) || item.ReservationID != b.ReservationID || item.Stage != "planned" && item.Stage != "captured" || validateExitStatus(e) != nil || e.AttemptID != b.AttemptID || e.MachineID != b.MachineID || e.HostBootID != b.HostBootID || e.InvocationID != b.InvocationID || e.Result != "success" || e.Code != "exited" || e.Status != "0" {
		return ErrBuilderCapture
	}
	var storage *SealingStorage
	if item.Complete == nil {
		fs := item.Filesystem
		if !importIDPattern.MatchString(item.CheckpointID) || fs.Bytes < 8<<30 || fs.Bytes > 65536<<30 || !validCleanFilesystem(fs, fs.Bytes) {
			return ErrBuilderCapture
		}
	} else {
		c := item.Complete
		storage = &c.Storage
		if item.CheckpointID != "" || item.Filesystem != (CleanRoot{}) || !importIDPattern.MatchString(c.GenerationID) || len(c.Filesystems) != len(c.Storage.Layout.Storage.Volumes) {
			return ErrBuilderCapture
		}
		if err := validateCompleteCaptureFilesystems(c.Storage, c.Filesystems); err != nil {
			return err
		}
	}
	return validatePreparationBinding(storage, b)
}

func scanBuilderCapture(row interface{ Scan(...any) error }) (BuilderSealCapture, error) {
	var item BuilderSealCapture
	var reservation, stage string
	var checkpoint, generation sql.NullString
	var data []byte
	if err := row.Scan(&reservation, &checkpoint, &generation, &stage, &data); err != nil {
		return item, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&item) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return item, ErrBuilderCapture
	}
	if validateBuilderCapture(item) != nil || reservation != item.ReservationID || checkpoint.String != item.CheckpointID || checkpoint.Valid != (item.Complete == nil) || generation.Valid != (item.Complete != nil) || item.Complete != nil && generation.String != item.Complete.GenerationID || stage != item.Stage {
		return item, ErrBuilderCapture
	}
	return item, nil
}

func (r *Registry) BuilderSealCaptures(ctx context.Context) ([]BuilderSealCapture, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT reservation_id FROM builder_seal_captures ORDER BY reservation_id")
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
	items := []BuilderSealCapture{}
	for _, id := range ids {
		item, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", id))
		if err != nil {
			return nil, err
		}
		if item.Complete != nil {
			g, err := r.diskGeneration(ctx, item.Complete.GenerationID)
			if err != nil || g.SealID != item.ReservationID || !reflect.DeepEqual(g.Layout, item.Complete.Storage.Layout) {
				return nil, errors.Join(ErrBuilderCapture, err)
			}
		}
		items = append(items, item)
	}
	return items, nil
}

func (r *Registry) captureSource(ctx context.Context, seal BuilderSealReservation) (StoragePool, diskOrigin, ExitStatus, error) {
	var store StoragePool
	var template diskOrigin
	var exit ExitStatus
	machine, err := r.Machine(ctx, seal.Machine.ID)
	if err != nil || machine != seal.Machine {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	root, err := r.rootDisk(ctx, machine.ID)
	if err != nil || root == nil || *root != seal.Root {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	attempt, err := r.launchAttempt(ctx, seal.AttemptID)
	if err != nil || !launchTerminal(attempt.Stage) || attempt.ForcedStop || attempt.MachineID != machine.ID || attempt.Plan.Root != seal.Root || attempt.Plan.Spec != machine.Spec || attempt.HostBootID != seal.HostBootID || attempt.Process.GuestBootID != seal.GuestBootID || attempt.Process.InvocationID != seal.InvocationID {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	observed, err := r.launcher.Observe(ctx, attempt)
	if err != nil || !observed.Inactive {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	exit, err = r.launcher.ExitStatus(ctx, attempt)
	if err != nil || validateExitStatus(exit) != nil || exit.AttemptID != attempt.ID || exit.MachineID != machine.ID || exit.HostBootID != seal.HostBootID || exit.InvocationID != seal.InvocationID || exit.Result != "success" || exit.Code != "exited" || exit.Status != "0" {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	retained, err := r.storageRecord(ctx)
	if err != nil || retained == nil || retained.ID != seal.Root.StoreID || retained.Stage != "ready" {
		return store, template, exit, errors.Join(ErrBuilderCapture, err)
	}
	store = *retained
	template, err = r.inspectRootLineage(ctx, machine, store, seal.Root)
	return store, template, exit, err
}

func (r *Registry) captureCheckpoint(ctx context.Context, item BuilderSealCapture, seal BuilderSealReservation) (RootCheckpoint, error) {
	cp, err := scanCheckpoint(r.db.QueryRowContext(ctx, "SELECT "+checkpointColumns+" FROM root_checkpoints WHERE id=?", item.CheckpointID))
	if err != nil || cp.Machine != seal.Machine || cp.Root != seal.Root || cp.ActorUID != item.ActorUID || cp.Root.CapacityBytes != item.Filesystem.Bytes || item.Stage == "captured" && cp.Stage != "ready" || item.Stage == "planned" && cp.Stage != "planned" {
		return cp, errors.Join(ErrBuilderCapture, err)
	}
	return cp, nil
}

// CaptureBuilderSeal owns validation, intent, native capture and publication.
// A committed capture intent permanently fences its builder, even if a native
// reply is lost. Only retry can finish it; generic checkpoints cannot advance it.
func (r *Registry) CaptureBuilderSeal(ctx context.Context, id string, actor uint32) (BuilderSealCapture, error) {
	if !importIDPattern.MatchString(id) {
		return BuilderSealCapture{}, ErrBuilderCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	seal, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", id))
	if err != nil || seal.Stage != "held" || seal.Storage != (SealStorageBinding{}) {
		return BuilderSealCapture{}, errors.Join(ErrBuilderCapture, err)
	}
	prepared, err := r.builderPreparation(ctx, id)
	if err != nil || prepared.Stage != "prepared" {
		return BuilderSealCapture{}, errors.Join(ErrBuilderCapture, err)
	}
	b := prepared.Binding
	if b.MachineID != seal.Machine.ID || b.RootID != seal.Root.ID || b.RootGUID != seal.Root.GUID || b.AttemptID != seal.AttemptID || b.HostBootID != seal.HostBootID || b.GuestBootID != seal.GuestBootID || b.InvocationID != seal.InvocationID || b.GuestUser != seal.Machine.GuestUser {
		return BuilderSealCapture{}, ErrBuilderCapture
	}
	item, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", id))
	if err == nil {
		if item.Binding != b {
			return item, ErrBuilderCapture
		}
		if item.Stage == "captured" {
			return item, r.inspectCapturedCheckpoint(ctx, item, seal)
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	store, template, exit, err := r.captureSource(ctx, seal)
	if err != nil {
		return item, err
	}
	clean, err := r.diskHost.InspectCleanRoot(ctx, store, template, seal.Root)
	if err != nil {
		return item, err
	}
	if item.ReservationID == "" {
		item, err = r.reserveBuilderCapture(ctx, seal, b, exit, clean, actor)
		if err != nil {
			return item, err
		}
	} else if item.Exit != exit || item.Filesystem != clean {
		return item, ErrBuilderCapture
	}
	cp, err := r.captureCheckpoint(ctx, item, seal)
	if err != nil {
		return item, err
	}
	guid, err := r.diskHost.CreateCheckpoint(ctx, store, template, cp)
	if err != nil || !validDiskGUID(guid) {
		return item, errors.Join(ErrBuilderCapture, err)
	}
	cp.Stage, cp.SnapshotGUID, cp.UpdatedAt = "ready", guid, time.Now().UTC()
	item.Stage, item.UpdatedAt = "captured", cp.UpdatedAt
	return item, r.publishBuilderCapture(ctx, item, cp)
}

func (r *Registry) inspectCapturedCheckpoint(ctx context.Context, item BuilderSealCapture, seal BuilderSealReservation) error {
	cp, err := r.captureCheckpoint(ctx, item, seal)
	if err != nil {
		return err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != cp.Root.StoreID {
		return errors.Join(ErrBuilderCapture, err)
	}
	guid, err := r.diskHost.InspectCheckpoint(ctx, *store, cp)
	if err != nil || guid != cp.SnapshotGUID {
		return errors.Join(ErrBuilderCapture, err)
	}
	return nil
}

func (r *Registry) reserveBuilderCapture(ctx context.Context, seal BuilderSealReservation, binding GuestPreparationBinding, exit ExitStatus, clean CleanRoot, actor uint32) (BuilderSealCapture, error) {
	if err := r.rootCheckpointBusy(ctx, seal.Machine.ID); err != nil {
		return BuilderSealCapture{}, err
	}
	id, err := newResourceID()
	if err != nil {
		return BuilderSealCapture{}, err
	}
	now := time.Now().UTC()
	cp := RootCheckpoint{ID: id, RequestID: id, ActorUID: actor, Machine: seal.Machine, Root: seal.Root, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	item := BuilderSealCapture{ReservationID: seal.ID, CheckpointID: id, Binding: binding, Exit: exit, Filesystem: clean, ActorUID: actor, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if validateCheckpoint(cp) != nil || validateBuilderCapture(item) != nil || clean.Bytes != seal.Root.CapacityBytes {
		return item, ErrBuilderCapture
	}
	checkpointData, err := json.Marshal(cp)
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
	if _, err := tx.ExecContext(ctx, "INSERT INTO root_checkpoints(id,machine_id,root_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,'planned',?)", cp.ID, cp.Machine.ID, cp.Root.ID, actor, cp.RequestID, checkpointData); err != nil {
		return item, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO builder_seal_captures(reservation_id,checkpoint_id,stage,record) VALUES(?,?,'planned',?)", item.ReservationID, id, data); err != nil {
		return item, err
	}
	return item, tx.Commit()
}

func (r *Registry) publishBuilderCapture(ctx context.Context, item BuilderSealCapture, cp RootCheckpoint) error {
	checkpointData, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	data, err := json.Marshal(item)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE root_checkpoints SET stage='ready',record=? WHERE id=? AND stage='planned'", checkpointData, cp.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	result, err = tx.ExecContext(ctx, "UPDATE builder_seal_captures SET stage='captured',record=? WHERE reservation_id=? AND stage='planned'", data, item.ReservationID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}
