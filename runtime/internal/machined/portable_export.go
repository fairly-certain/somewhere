package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

type PortableExportReview struct {
	Source            RootCheckpoint     `json:"source,omitzero" yaml:"source,omitempty"`
	Disks             *DiskGeneration    `json:"disks,omitempty" yaml:"disks,omitempty"`
	Storage           PersistentStorage  `json:"storage" yaml:"storage"`
	Artifacts         []PortableArtifact `json:"artifacts" yaml:"artifacts"`
	RequiredHostBytes int64              `json:"required_host_bytes" yaml:"required_host_bytes"`
	RequiredPoolBytes int64              `json:"required_pool_bytes" yaml:"required_pool_bytes"`
	HostReserveBytes  int64              `json:"host_reserve_bytes" yaml:"host_reserve_bytes"`
}

func (r *Registry) exportArtifact(ctx context.Context, expected runtimeimage.Description) (runtimeimage.Bundle, error) {
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT description FROM artifacts WHERE kind=? AND digest=?", expected.Kind, expected.ManifestSHA256).Scan(&raw); err != nil {
		return runtimeimage.Bundle{}, err
	}
	var stored runtimeimage.Description
	if json.Unmarshal(raw, &stored) != nil || !reflect.DeepEqual(stored, expected) {
		return runtimeimage.Bundle{}, ErrPortableExport
	}
	bundle, _, err := loadExportBundle(r.directory, expected)
	return bundle, err
}
func (r *Registry) ReviewCheckpointExport(ctx context.Context, checkpoint string) (PortableExportReview, error) {
	if !importIDPattern.MatchString(checkpoint) {
		return PortableExportReview{}, ErrStorageRequest
	}
	source, err := r.rootCheckpoint(ctx, checkpoint)
	if err != nil || source.Stage != "ready" {
		return PortableExportReview{}, errors.Join(ErrPortableExport, err)
	}
	storage, err := r.PersistentStorage(ctx, source.Machine.ID)
	if err != nil || !reflect.DeepEqual(storage, rootStorage(source.Root)) {
		return PortableExportReview{}, errors.Join(ErrPersistentStorage, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.ID != source.Root.StoreID {
		return PortableExportReview{}, errors.Join(ErrPortableExport, err)
	}
	if guid, err := r.diskHost.InspectCheckpoint(ctx, *store, source); err != nil || guid != source.SnapshotGUID {
		return PortableExportReview{}, errors.Join(ErrPortableExport, err)
	}
	return r.reviewExportArtifacts(ctx, PortableExport{Source: source, Storage: storage})
}
func (r *Registry) reviewExportArtifacts(ctx context.Context, selection PortableExport) (PortableExportReview, error) {
	artifacts, err := r.Artifacts(ctx)
	if err != nil {
		return PortableExportReview{}, err
	}
	machine := selection.sourceMachine()
	result := PortableExportReview{Source: selection.Source, Disks: selection.Disks, Storage: selection.Storage, HostReserveBytes: 64 << 30}
	var volumeBytes int64
	for _, v := range selection.Storage.Volumes {
		volumeBytes += v.Bytes
	}
	result.RequiredPoolBytes = volumeBytes + 1<<30
	pins := []string{machine.Spec.ImageSHA256, machine.Spec.KernelSHA256, machine.Spec.VMMSHA256}
	for i, kind := range []runtimeimage.Kind{runtimeimage.ImageKind, runtimeimage.KernelKind, runtimeimage.VMMKind} {
		found := false
		for _, artifact := range artifacts {
			if artifact.Description.Kind != kind || artifact.Description.ManifestSHA256 != pins[i] {
				continue
			}
			bundle, err := r.exportArtifact(ctx, artifact.Description)
			if err != nil {
				return result, err
			}
			result.Artifacts = append(result.Artifacts, PortableArtifact{Description: bundle.Description(), ArchiveBytes: bundle.ArchiveSize()})
			found = true
			break
		}
		if !found {
			return result, ErrDefinitionArtifacts
		}
	}
	selection.ID = "11111111111111111111111111111111"
	selection.Artifacts = result.Artifacts
	manifest := selection.expectedManifest()
	limit, err := manifest.ArchiveLimit()
	if err != nil {
		return result, err
	}
	result.RequiredHostBytes = limit + volumeBytes
	for _, a := range result.Artifacts {
		result.RequiredHostBytes += a.ArchiveBytes
	}
	return result, nil
}
func (r *Registry) reservePortableExport(ctx context.Context, selection PortableExport, request string, actor uint32) (PortableExport, error) {
	if !importIDPattern.MatchString(selection.sourceID()) || !importIDPattern.MatchString(request) {
		return PortableExport{}, ErrStorageRequest
	}
	previous, err := scanPortableExport(r.db.QueryRowContext(ctx, "SELECT "+portableExportColumns+" FROM portable_exports WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if previous.sourceID() != selection.sourceID() || (previous.Disks == nil) != (selection.Disks == nil) {
			return previous, ErrPortableExport
		}
		return previous, r.checkExportRelations(ctx, previous)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return previous, err
	}
	var review PortableExportReview
	if selection.Disks == nil {
		review, err = r.ReviewCheckpointExport(ctx, selection.Source.ID)
	} else {
		review, err = r.reviewDiskGenerationExport(ctx, selection.Disks.ID)
	}
	if err != nil {
		return previous, err
	}
	if err := r.requireArchiveSpace(ctx, review.RequiredHostBytes, "", "", ""); err != nil {
		return previous, err
	}
	id, err := newResourceID()
	if err != nil {
		return previous, err
	}
	now := time.Now().UTC()
	item := PortableExport{ID: id, RequestID: request, ActorUID: actor, Source: review.Source, Disks: review.Disks, Storage: review.Storage, Artifacts: review.Artifacts, RequiredHostBytes: review.RequiredHostBytes, Stage: "preparing", CreatedAt: now, UpdatedAt: now}
	item.Manifest = item.expectedManifest()
	if item.Disks != nil {
		for range item.Storage.Volumes {
			reader, err := newResourceID()
			if err != nil {
				return item, err
			}
			item.VolumeCopies = append(item.VolumeCopies, PortableVolumeCopy{ReaderID: reader})
		}
	}
	if err := validatePortableExport(item); err != nil {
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
	var checkpoint, generation sql.NullString
	if item.Disks == nil {
		checkpoint = sql.NullString{String: item.Source.ID, Valid: true}
	} else {
		generation = sql.NullString{String: item.Disks.ID, Valid: true}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO portable_exports(id,checkpoint_id,disk_generation_id,machine_id,root_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?,'preparing',?)", item.ID, checkpoint, generation, item.sourceMachine().ID, item.Storage.Volumes[0].ID, actor, request, raw); err != nil {
		return item, err
	}
	for i, v := range item.VolumeCopies {
		if _, err := tx.ExecContext(ctx, "INSERT INTO portable_export_volumes(export_id,generation_id,position,reader_id,checkpoint_id) VALUES(?,?,?,?,?)", item.ID, item.Disks.ID, i, v.ReaderID, item.Disks.Snapshots[i].ID); err != nil {
			return item, err
		}
	}
	for _, artifact := range item.Artifacts {
		if _, err := tx.ExecContext(ctx, "INSERT INTO portable_export_artifacts(export_id,kind,digest) VALUES(?,?,?)", item.ID, artifact.Description.Kind, artifact.Description.ManifestSHA256); err != nil {
			return item, err
		}
	}
	return item, tx.Commit()
}
func (r *Registry) requireArchiveSpace(ctx context.Context, bytes int64, own, ownImport, ownRestore string) error {
	available, err := r.exportFiles.AvailableBytes(ctx)
	if err != nil {
		return err
	}
	pending, err := r.PortableExports(ctx)
	if err != nil {
		return err
	}
	if bytes < 0 || available < 64<<30 {
		return ErrStorageUnavailable
	}
	remaining := available - 64<<30
	for _, item := range pending {
		if item.ID != own && item.Stage != "ready" {
			needed, err := r.remainingExportBytes(item)
			if err != nil {
				return err
			}
			if needed > remaining {
				return ErrStorageUnavailable
			}
			remaining -= needed
		}
	}
	imports, err := r.db.QueryContext(ctx, "SELECT "+portableImportColumns+" FROM portable_imports WHERE stage<>'ready'")
	if err != nil {
		return err
	}
	defer func() { _ = imports.Close() }()
	needed := uint64(bytes)
	for imports.Next() {
		item, err := scanPortableImport(imports)
		if err != nil {
			return err
		}
		reserved, err := r.remainingImportBytes(item)
		if err != nil {
			return err
		}
		if item.ID == ownImport {
			needed = reserved
			continue
		}
		if reserved > remaining {
			return ErrStorageUnavailable
		}
		remaining -= reserved
	}
	if err := imports.Err(); err != nil {
		return err
	}
	if err := imports.Close(); err != nil {
		return err
	}
	rows, err := r.db.QueryContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE stage<>'ready'")
	if err != nil {
		return err
	}
	var restores []PortableRestore
	for rows.Next() {
		item, scanErr := scanPortableRestore(rows)
		if scanErr != nil {
			_ = rows.Close()
			return scanErr
		}
		restores = append(restores, item)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, item := range restores {
		reserved, err := r.remainingPortableRestoreBytes(ctx, item)
		if err != nil {
			return err
		}
		if item.ID == ownRestore {
			needed = reserved
			continue
		}
		if reserved > remaining {
			return ErrStorageUnavailable
		}
		remaining -= reserved
	}
	if own != "" {
		item, err := r.portableExport(ctx, own)
		if err != nil {
			return err
		}
		needed, err = r.remainingExportBytes(item)
		if err != nil {
			return err
		}
	}
	if needed > remaining {
		return fmt.Errorf("%w: portable archive work exceeds available space after host reserve and retained export/import reservations", ErrStorageUnavailable)
	}
	return nil
}

// ExportCheckpoint never opens the source root for writing. Its immutable
// checkpoint and before-effect intent outlive the management process.
func (r *Registry) ExportCheckpoint(ctx context.Context, checkpoint, request string, actor uint32) (PortableExport, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	source, err := r.rootCheckpoint(ctx, checkpoint)
	if err != nil {
		return PortableExport{}, err
	}
	return r.exportPortableLocked(ctx, PortableExport{Source: source}, request, actor)
}
func (r *Registry) ExportDiskGeneration(ctx context.Context, generation, request string, actor uint32) (PortableExport, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	source, err := r.diskGeneration(ctx, generation)
	if err != nil || source.Stage != "ready" || source.SuspensionID != "" || source.SealID != "" {
		return PortableExport{}, errors.Join(ErrPortableExport, err)
	}
	return r.exportPortableLocked(ctx, PortableExport{Disks: &source}, request, actor)
}
func (r *Registry) exportPortableLocked(ctx context.Context, selection PortableExport, request string, actor uint32) (PortableExport, error) {
	if err := r.destructionBusy(ctx, selection.sourceMachine().ID); err != nil {
		return PortableExport{}, err
	}
	item, err := r.reservePortableExport(ctx, selection, request, actor)
	if err != nil {
		return item, err
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(item.RequiredHostBytes))
	defer cancel()
	fail := func(cause error) (PortableExport, error) {
		if item.Stage == "ready" {
			return item, errors.Join(ErrPortableExport, cause)
		}
		item.ErrorCode = "portable-export-" + item.Stage + "-incomplete"
		item.UpdatedAt = time.Now().UTC()
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return item, errors.Join(ErrPortableExport, cause, r.savePortableExport(cleanup, item))
	}
	advance := func(stage string) error {
		item.Stage = stage
		item.ErrorCode = ""
		item.UpdatedAt = time.Now().UTC()
		return r.savePortableExport(ctx, item)
	}
	if item.Stage == "ready" {
		return r.verifyPortableExport(ctx, item)
	}
	var store StoragePool
	// Once every complete-generation reader removal is durably acknowledged,
	// final file cleanup and ready publication need no source-pool access.
	if item.Stage != "cleanup" || !item.readersCleaned() {
		current, err := r.storageRecord(ctx)
		if err != nil || current == nil || current.Stage != "ready" || current.ID != item.Storage.Volumes[0].StoreID {
			return fail(errors.Join(ErrPortableExport, err))
		}
		store = *current
		if err := r.inspectExportSource(ctx, store, item); err != nil {
			return fail(err)
		}
	}
	if item.Stage != "cleanup" {
		if err := r.requireArchiveSpace(ctx, item.RequiredHostBytes, item.ID, "", ""); err != nil {
			return fail(err)
		}
	}
	stage, err := r.openExportStage(item)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = stage.Close() }()
	if item.Stage == "preparing" {
		copies, err := r.stageExportArtifacts(ctx, stage, item)
		item.ArtifactCopies = copies
		if err != nil {
			return fail(err)
		}
		for i := range item.Storage.Volumes {
			next := item.volumeProgress(i)
			prepared, err := r.diskHost.PrepareExportSource(ctx, store, item, i)
			if next.ScratchGUID != "" && prepared.GUID != "" && next.ScratchGUID != prepared.GUID {
				return fail(ErrPortableExport)
			}
			if prepared.GUID != "" {
				next.ScratchGUID = prepared.GUID
			}
			if prepared.Filesystem != (CleanRoot{}) {
				fs := prepared.Filesystem
				next.Filesystem = &fs
			}
			item.setVolumeProgress(i, next)
			if err != nil {
				return fail(err)
			}
			if err := r.savePortableExport(ctx, item); err != nil {
				return item, err
			}
		}
		if err := advance("copying"); err != nil {
			return item, err
		}
	}
	if item.Stage == "copying" {
		for i, v := range item.Storage.Volumes {
			next := item.volumeProgress(i)
			if next.Copy.Bytes != 0 {
				if err := fileExportMember(ctx, stage, runtimebackup.Member{Name: "source/volumes/" + v.ID + ".raw", Bytes: next.Copy.Bytes, SHA256: next.Copy.SHA256}); err != nil {
					return fail(err)
				}
				continue
			}
			prepared, err := r.diskHost.PrepareExportSource(ctx, store, item, i)
			if err != nil || prepared.GUID != next.ScratchGUID || !exportFilesystemMatches(next.Filesystem, prepared.Filesystem) {
				return fail(errors.Join(ErrPortableExport, err))
			}
			copied, err := r.copyExportVolume(ctx, stage, store, item, i)
			next.Copy = copied
			item.setVolumeProgress(i, next)
			if err != nil {
				return fail(err)
			}
			if err := r.savePortableExport(ctx, item); err != nil {
				return item, err
			}
		}
		if err := r.inspectExportSource(ctx, store, item); err != nil {
			return fail(err)
		}
		if err := advance("packing"); err != nil {
			return item, err
		}
	}
	if item.Stage == "packing" {
		receipt, err := runtimebackup.Export(ctx, filepath.Join(stage.Name(), "source"), filepath.Join(stage.Name(), "backup.forge"))
		if err != nil {
			return fail(err)
		}
		if err := checkExportArchive(item, &receipt); err != nil {
			return fail(err)
		}
		item.Archive = &receipt
		if err := advance("cleanup"); err != nil {
			return item, err
		}
	}
	if item.Stage == "cleanup" {
		if _, err := r.verifyPortableExport(ctx, item); err != nil {
			return fail(err)
		}
		for i := range item.Storage.Volumes {
			next := item.volumeProgress(i)
			if next.Cleaned {
				continue
			}
			if err := r.diskHost.CleanupExportSource(ctx, store, item, i); err != nil {
				return fail(err)
			}
			if item.Disks != nil {
				next.Cleaned = true
				item.setVolumeProgress(i, next)
				if err := r.savePortableExport(ctx, item); err != nil {
					return item, err
				}
			}
		}
		if err := cleanupExportFiles(ctx, stage, item); err != nil {
			return fail(err)
		}
		if err := advance("ready"); err != nil {
			return item, err
		}
	}
	return item, nil
}
