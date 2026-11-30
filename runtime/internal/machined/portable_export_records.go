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

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

var ErrPortableExport = errors.New("portable checkpoint export is incomplete or its retained proof differs")

const portableExportColumns = "id,checkpoint_id,machine_id,root_id,actor_uid,request_id,stage,record,disk_generation_id"

type PortableArtifact struct {
	Description  runtimeimage.Description `json:"description" yaml:"description"`
	ArchiveBytes int64                    `json:"archive_bytes" yaml:"archive_bytes"`
}

type PortableExport struct {
	ID                string                 `json:"id" yaml:"id"`
	RequestID         string                 `json:"request_id" yaml:"request_id"`
	ActorUID          uint32                 `json:"actor_uid" yaml:"actor_uid"`
	Source            RootCheckpoint         `json:"source,omitzero" yaml:"source,omitempty"`
	Disks             *DiskGeneration        `json:"disks,omitempty" yaml:"disks,omitempty"`
	VolumeCopies      []PortableVolumeCopy   `json:"volume_copies,omitempty" yaml:"volume_copies,omitempty"`
	Storage           PersistentStorage      `json:"storage" yaml:"storage"`
	Artifacts         []PortableArtifact     `json:"artifacts" yaml:"artifacts"`
	Manifest          runtimebackup.Manifest `json:"manifest" yaml:"manifest"`
	RequiredHostBytes int64                  `json:"required_host_bytes" yaml:"required_host_bytes"`
	Stage             string                 `json:"stage" yaml:"stage"`
	ScratchGUID       string                 `json:"scratch_guid,omitempty" yaml:"scratch_guid,omitempty"`
	Filesystem        CleanRoot              `json:"filesystem" yaml:"filesystem"`
	ArtifactCopies    []runtimebackup.Member `json:"artifact_copies,omitempty" yaml:"artifact_copies,omitempty"`
	Copy              RootCopyEvidence       `json:"copy" yaml:"copy"`
	Archive           *runtimebackup.Receipt `json:"archive,omitempty" yaml:"archive,omitempty"`
	CreatedAt         time.Time              `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time              `json:"updated_at" yaml:"updated_at"`
	ErrorCode         string                 `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

func validatePortableExport(item PortableExport) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.RequestID) || validateExportStorage(item) != nil || item.CreatedAt.IsZero() || item.UpdatedAt.IsZero() {
		return ErrPortableExport
	}
	if len(item.Artifacts) != 3 || !reflect.DeepEqual(item.Manifest, item.expectedManifest()) {
		return ErrPortableExport
	}
	if err := validateExportArtifacts(item.sourceMachine(), item.Artifacts); err != nil {
		return err
	}
	limit, err := item.Manifest.ArchiveLimit()
	if err != nil {
		return errors.Join(ErrPortableExport, err)
	}
	var staging int64
	for _, a := range item.Manifest.Artifacts {
		staging += a.Bytes
	}
	for _, volume := range item.Storage.Volumes {
		staging += volume.Bytes
	}
	if item.RequiredHostBytes != staging+limit {
		return ErrPortableExport
	}
	switch item.Stage {
	case "preparing", "copying", "packing", "cleanup", "ready":
	default:
		return ErrPortableExport
	}
	if item.Stage != "preparing" && len(item.ArtifactCopies) != 3 {
		return ErrPortableExport
	}
	for i, member := range item.ArtifactCopies {
		if i >= 3 || member.Name != "artifacts/"+string(item.Artifacts[i].Description.Kind)+".tar" || member.Bytes != item.Manifest.Artifacts[i].Bytes || !artifactDigestPattern.MatchString(member.SHA256) {
			return ErrPortableExport
		}
	}
	if item.Stage == "cleanup" || item.Stage == "ready" {
		if err := checkExportArchive(item, item.Archive); err != nil {
			return err
		}
	} else if item.Archive != nil {
		return ErrPortableExport
	}
	return nil
}
func checkExportArchive(item PortableExport, archive *runtimebackup.Receipt) error {
	if archive == nil || !reflect.DeepEqual(archive.Manifest, item.Manifest) || !artifactDigestPattern.MatchString(archive.ArchiveSHA256) {
		return ErrPortableExport
	}
	limit, err := item.Manifest.ArchiveLimit()
	if err != nil || archive.ArchiveBytes < 1 || archive.ArchiveBytes > limit || len(archive.Members) != 3+len(item.Storage.Volumes) {
		return ErrPortableExport
	}
	if !reflect.DeepEqual(archive.Members[:3], item.ArtifactCopies) {
		return ErrPortableExport
	}
	for _, member := range archive.Members[3:] {
		found := false
		for i, volume := range item.Storage.Volumes {
			if member.Name == "volumes/"+volume.ID+".raw" {
				state := item.volumeProgress(i)
				if member.Bytes != state.Copy.Bytes || member.SHA256 != state.Copy.SHA256 {
					return ErrPortableExport
				}
				found = true
				break
			}
		}
		if !found {
			return ErrPortableExport
		}
	}
	if archive.Validate() != nil {
		return ErrPortableExport
	}
	return nil
}
func exportManifest(id string, source RootCheckpoint, artifacts []PortableArtifact) runtimebackup.Manifest {
	m := source.Machine
	result := runtimebackup.Manifest{Schema: 1, ID: id, CapturedAt: source.UpdatedAt, Machine: runtimebackup.Machine{SourceID: m.ID, Name: m.Spec.Name, Architecture: m.Architecture, CPUs: m.Spec.CPUs, MemoryMiB: m.Spec.MemoryMiB, GuestUser: m.GuestUser, GuestProtocol: m.GuestProtocol, KernelRelease: m.KernelRelease}, Volumes: []runtimebackup.Volume{{ID: source.Root.ID, Role: "root", SourceGUID: source.Root.GUID, Bytes: source.Root.CapacityBytes}}}
	for _, a := range artifacts {
		result.Artifacts = append(result.Artifacts, runtimebackup.Artifact{Kind: string(a.Description.Kind), ManifestSHA256: a.Description.ManifestSHA256, Bytes: a.ArchiveBytes})
	}
	return result
}
func scanPortableExport(row interface{ Scan(...any) error }) (PortableExport, error) {
	var item PortableExport
	var id, machine, root, request, stage string
	var checkpoint, generation sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &checkpoint, &machine, &root, &actor, &request, &stage, &raw, &generation); err != nil {
		return item, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&item) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validatePortableExport(item) != nil || item.ID != id || item.sourceMachine().ID != machine || item.Storage.Volumes[0].ID != root || item.RequestID != request || item.ActorUID != actor || item.Stage != stage {
		return item, ErrPortableExport
	}
	if item.Disks == nil {
		if !checkpoint.Valid || checkpoint.String != item.Source.ID || generation.Valid {
			return item, ErrPortableExport
		}
	} else if checkpoint.Valid || !generation.Valid || generation.String != item.Disks.ID {
		return item, ErrPortableExport
	}
	return item, nil
}

func (r *Registry) PortableExports(ctx context.Context) ([]PortableExport, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+portableExportColumns+" FROM portable_exports ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []PortableExport{}
	for rows.Next() {
		item, err := scanPortableExport(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	for _, item := range result {
		if err := r.checkExportRelations(ctx, item); err != nil {
			return nil, err
		}
	}
	return result, nil
}
func (r *Registry) portableExport(ctx context.Context, id string) (PortableExport, error) {
	if !importIDPattern.MatchString(id) {
		return PortableExport{}, ErrPortableExport
	}
	item, err := scanPortableExport(r.db.QueryRowContext(ctx, "SELECT "+portableExportColumns+" FROM portable_exports WHERE id=?", id))
	if err == nil {
		err = r.checkExportRelations(ctx, item)
	}
	return item, err
}
func (r *Registry) savePortableExport(ctx context.Context, item PortableExport) error {
	if err := validatePortableExport(item); err != nil {
		return err
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var checkpoint, generation sql.NullString
	if item.Disks == nil {
		checkpoint = sql.NullString{String: item.Source.ID, Valid: true}
	} else {
		generation = sql.NullString{String: item.Disks.ID, Valid: true}
	}
	result, err := tx.ExecContext(ctx, "UPDATE portable_exports SET stage=?,record=? WHERE id=? AND checkpoint_id IS ? AND disk_generation_id IS ? AND machine_id=? AND root_id=? AND actor_uid=? AND request_id=?", item.Stage, raw, item.ID, checkpoint, generation, item.sourceMachine().ID, item.Storage.Volumes[0].ID, item.ActorUID, item.RequestID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	for i, v := range item.VolumeCopies {
		guid := sql.NullString{String: v.ScratchGUID, Valid: v.ScratchGUID != ""}
		sha := sql.NullString{String: v.Copy.SHA256, Valid: v.Copy.SHA256 != ""}
		result, err := tx.ExecContext(ctx, `UPDATE portable_export_volumes SET reader_guid=?,copy_sha256=?,cleaned=?
 WHERE export_id=? AND generation_id=? AND position=? AND reader_id=? AND checkpoint_id=?
 AND (reader_guid IS NULL OR reader_guid IS ?) AND (copy_sha256 IS NULL OR copy_sha256 IS ?) AND cleaned<=?`, guid, sha, v.Cleaned, item.ID, item.Disks.ID, i, v.ReaderID, item.Disks.Snapshots[i].ID, guid, sha, v.Cleaned)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (r *Registry) checkExportRelations(ctx context.Context, item PortableExport) error {
	if item.Disks == nil {
		source, err := r.rootCheckpoint(ctx, item.Source.ID)
		if err != nil || !reflect.DeepEqual(source, item.Source) {
			return errors.Join(ErrPortableExport, err)
		}
	} else {
		source, err := r.diskGeneration(ctx, item.Disks.ID)
		if err != nil || !reflect.DeepEqual(source, *item.Disks) {
			return errors.Join(ErrPortableExport, err)
		}
	}
	rows, err := r.db.QueryContext(ctx, "SELECT generation_id,position,reader_id,checkpoint_id,reader_guid,copy_sha256,cleaned FROM portable_export_volumes WHERE export_id=? ORDER BY position", item.ID)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	count := 0
	for rows.Next() {
		var i int
		var generation, reader, checkpoint string
		var guid, sha sql.NullString
		var cleaned bool
		if err := rows.Scan(&generation, &i, &reader, &checkpoint, &guid, &sha, &cleaned); err != nil {
			return err
		}
		if item.Disks == nil || i != count || i >= len(item.VolumeCopies) {
			return ErrPortableExport
		}
		v := item.VolumeCopies[i]
		if generation != item.Disks.ID || reader != v.ReaderID || checkpoint != item.Disks.Snapshots[i].ID || guid.String != v.ScratchGUID || guid.Valid != (v.ScratchGUID != "") || sha.String != v.Copy.SHA256 || sha.Valid != (v.Copy.SHA256 != "") || cleaned != v.Cleaned {
			return ErrPortableExport
		}
		count++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if count != len(item.VolumeCopies) {
		return ErrPortableExport
	}
	machine := item.sourceMachine()
	err = r.db.QueryRowContext(ctx, `SELECT count(*) FROM portable_export_artifacts WHERE export_id=? AND
 ((kind='image' AND digest=?) OR (kind='kernel' AND digest=?) OR (kind='vmm' AND digest=?))`, item.ID, machine.Spec.ImageSHA256, machine.Spec.KernelSHA256, machine.Spec.VMMSHA256).Scan(&count)
	if err != nil || count != 3 {
		return errors.Join(ErrPortableExport, err)
	}
	return nil
}
