package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

const completeBuilderCaptureCapability = "complete-builder-capture"

// The graph reader uses the raw capture row, so resolving a generation never
// recursively resolves that same generation through its capture certificate.
func (r *Registry) sealedGenerationBinding(ctx context.Context, g DiskGeneration) error {
	seal, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", g.SealID))
	if err != nil || seal.Stage != "held" || seal.Machine != g.Machine || seal.Storage.LayoutID != g.Layout.ID || seal.Storage.LayoutSHA256 != layoutDigest(&g.Layout) {
		return errors.Join(ErrBuilderCapture, err)
	}
	prepared, err := r.builderPreparation(ctx, g.SealID)
	if err != nil || prepared.Stage != "prepared" || prepared.Storage == nil || !preparationSealBinding(prepared, seal) {
		return errors.Join(ErrBuilderCapture, err)
	}
	capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", g.SealID))
	if err != nil || capture.Complete == nil || capture.Complete.GenerationID != g.ID || capture.Binding != prepared.Binding || capture.ActorUID != g.ActorUID || g.RequestID != g.ID || !reflect.DeepEqual(capture.Complete.Storage, *prepared.Storage) || !reflect.DeepEqual(g.Layout, capture.Complete.Storage.Layout) || capture.Stage == "captured" && g.Stage != "ready" {
		return errors.Join(ErrBuilderCapture, err)
	}
	return nil
}

func (r *Registry) completeCaptureSource(ctx context.Context, seal BuilderSealReservation, prepared BuilderSealPreparation) (StoragePool, ExitStatus, []CleanRoot, error) {
	var empty StoragePool
	var exit ExitStatus
	if prepared.Stage != "prepared" || prepared.Storage == nil || !preparationSealBinding(prepared, seal) {
		return empty, exit, nil, ErrBuilderCapture
	}
	b, err := r.sealStorageBuilder(ctx, seal.Machine.ID, seal.Storage.LayoutID)
	if err != nil || sealStorageBinding(*b) != seal.Storage || !reflect.DeepEqual(*b.Layout, prepared.Storage.Layout) || !reflect.DeepEqual(b.Filesystems, prepared.Storage.Filesystems) {
		return empty, exit, nil, errors.Join(ErrBuilderCapture, err)
	}
	attempt, err := r.launchAttempt(ctx, seal.AttemptID)
	if err != nil || layoutDigest(attempt.Plan.StorageLayout) != seal.Storage.LayoutSHA256 {
		return empty, exit, nil, errors.Join(ErrBuilderCapture, err)
	}
	store, origin, exit, err := r.captureSource(ctx, seal)
	if err != nil {
		return store, exit, nil, err
	}
	if err := r.inspectSelectedStorage(ctx, store, b.storage(), b.Data); err != nil {
		return store, exit, nil, err
	}
	root, err := r.diskHost.InspectCleanRoot(ctx, store, origin, seal.Root)
	if err != nil {
		return store, exit, nil, err
	}
	filesystems := []CleanRoot{root}
	for _, volume := range b.Data {
		clean, err := r.diskHost.InspectCleanData(ctx, store, volume)
		if err != nil {
			return store, exit, nil, err
		}
		filesystems = append(filesystems, clean)
	}
	// Validate native shutdown metadata against the retained guest filesystem
	// plan before reserving any snapshot. No mount or repair is permitted here.
	if err := validateCompleteCaptureFilesystems(*prepared.Storage, filesystems); err != nil {
		return store, exit, nil, err
	}

	return store, exit, filesystems, nil
}

func (r *Registry) reserveCompleteBuilderCapture(ctx context.Context, seal BuilderSealReservation, prepared BuilderSealPreparation, exit ExitStatus, filesystems []CleanRoot, actor uint32) (BuilderSealCapture, DiskGeneration, error) {
	var capture BuilderSealCapture
	if err := r.diskGenerationBusy(ctx, seal.Machine.ID, ""); err != nil {
		return capture, DiskGeneration{}, err
	}
	id, err := newResourceID()
	if err != nil {
		return capture, DiskGeneration{}, err
	}
	now := time.Now().UTC()
	g := DiskGeneration{SealID: seal.ID, ID: id, RequestID: id, ActorUID: actor, Machine: seal.Machine, Layout: prepared.Storage.Layout, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	for range g.Layout.Storage.Volumes {
		id, err := newResourceID()
		if err != nil {
			return capture, g, err
		}
		g.Snapshots = append(g.Snapshots, VolumeCheckpoint{ID: id})
	}
	capture = BuilderSealCapture{ReservationID: seal.ID, Binding: prepared.Binding, Exit: exit, ActorUID: actor, Complete: &BuilderCompleteCapture{GenerationID: g.ID, Storage: *prepared.Storage, Filesystems: filesystems}, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if validateBuilderCapture(capture) != nil || validateDiskGeneration(g) != nil {
		return capture, g, ErrBuilderCapture
	}
	raw, err := json.Marshal(capture)
	if err != nil {
		return capture, g, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return capture, g, err
	}
	defer func() { _ = tx.Rollback() }()
	if err := insertDiskGeneration(ctx, tx, g); err != nil {
		return capture, g, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO builder_seal_captures(reservation_id,disk_generation_id,stage,record) VALUES(?,?,'planned',?)", seal.ID, g.ID, raw); err != nil {
		return capture, g, err
	}
	return capture, g, tx.Commit()
}

// CaptureCompleteBuilderSeal retains the whole prepared disk set. The held
// reservation already excludes writers, so native waits never hold launchMu.
func (r *Registry) CaptureCompleteBuilderSeal(ctx context.Context, id, layout string, actor uint32) (BuilderSealCapture, error) {
	var item BuilderSealCapture
	if !importIDPattern.MatchString(id) || !importIDPattern.MatchString(layout) {
		return item, ErrBuilderCapture
	}
	ctx, cancel := context.WithTimeout(ctx, checkpointTimeout)
	defer cancel()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	seal, err := scanBuilderSeal(r.db.QueryRowContext(ctx, "SELECT "+builderSealColumns+" FROM builder_seal_reservations WHERE id=?", id))
	if err != nil || seal.Stage != "held" || seal.Storage.LayoutID != layout {
		return item, errors.Join(ErrBuilderCapture, err)
	}
	prepared, err := r.builderPreparation(ctx, id)
	if err != nil || prepared.Storage == nil || !preparationSealBinding(prepared, seal) {
		return item, errors.Join(ErrBuilderCapture, err)
	}
	item, previous := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", id))
	if previous != nil && !errors.Is(previous, sql.ErrNoRows) {
		return item, previous
	}
	var g DiskGeneration
	if previous == nil {
		if item.Complete == nil || item.Binding != prepared.Binding || !reflect.DeepEqual(item.Complete.Storage, *prepared.Storage) {
			return item, ErrBuilderCapture
		}
		g, err = r.diskGeneration(ctx, item.Complete.GenerationID)
		if err != nil {
			return item, err
		}
	}
	store, exit, filesystems, err := r.completeCaptureSource(ctx, seal, prepared)
	if err != nil {
		return item, err
	}
	if previous == nil {
		if item.Exit != exit || !reflect.DeepEqual(item.Complete.Filesystems, filesystems) {
			return item, ErrBuilderCapture
		}
	} else {
		item, g, err = r.reserveCompleteBuilderCapture(ctx, seal, prepared, exit, filesystems, actor)
		if err != nil {
			return item, err
		}
	}
	if g.Stage != "ready" {
		g, err = r.captureDiskGeneration(ctx, g, store)
		if err != nil {
			return item, err
		}
	}
	if err := r.diskHost.VerifyStorageGeneration(ctx, store, g); err != nil {
		return item, err
	}
	// A ready generation can survive a lost final acknowledgement. Recheck the
	// same stopped source and all clean metadata before acknowledging the capture.
	_, afterExit, after, err := r.completeCaptureSource(ctx, seal, prepared)
	if err != nil || afterExit != item.Exit || !reflect.DeepEqual(after, item.Complete.Filesystems) {
		return item, errors.Join(ErrBuilderCapture, err)
	}
	if item.Stage == "captured" {
		return item, nil
	}
	item.Stage, item.UpdatedAt = "captured", time.Now().UTC()
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE builder_seal_captures SET stage='captured',record=? WHERE reservation_id=? AND disk_generation_id=? AND checkpoint_id IS NULL AND stage='planned'", raw, id, g.ID)
	return item, diskJournalResult(result, err)
}

func validateCompleteCaptureFilesystems(storage SealingStorage, filesystems []CleanRoot) error {
	if len(filesystems) != len(storage.Layout.Storage.Volumes) || len(filesystems) == 0 {
		return ErrBuilderCapture
	}
	seen := map[string]bool{}
	for i, fs := range filesystems {
		if !validCleanFilesystem(fs, storage.Layout.Storage.Volumes[i].Bytes) || seen[fs.UUID] || i > 0 && (i > len(storage.Filesystems) || fs.UUID != storage.Filesystems[i-1].UUID) {
			return ErrBuilderCapture
		}
		seen[fs.UUID] = true
	}
	return nil
}
