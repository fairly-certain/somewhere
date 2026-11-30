package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

const PortableRestorePurpose = "portable-restore"
const portableRestoreMode = "portable-restore"
const portableRestoreColumns = "id,import_id,actor_uid,request_id,name,machine_id,stage,record,storage_layout_id"

var ErrPortableRestore = errors.New("portable VM restoration requires inspection; retain the archive and destination and retry the same request")

type PortableRestoreRequest struct {
	ImportID        string `json:"import_id"`
	RequestID       string `json:"request_id"`
	Name            string `json:"name"`
	StorageLayoutID string `json:"storage_layout_id,omitempty"`
}

type PortableIdentityPreparation struct {
	Binding       GuestActivationBinding `json:"binding"`
	RestoreID     string                 `json:"restore_id"`
	Source        runtimebackup.Machine  `json:"source"`
	SourceRoot    runtimebackup.Volume   `json:"source_root"`
	OldMachineID  string                 `json:"old_machine_id"`
	OldPublicKeys map[string]string      `json:"old_public_keys"`
}

// PortableRestore owns a fresh destination, never an in-place source overwrite.
// Ready requires identity activation in a later isolated boot and checked stop.
type PortableRestore struct {
	StorageCheck      *PortableStorageCheck        `json:"storage_check,omitempty" yaml:"storage_check,omitempty"`
	LayoutID          string                       `json:"layout_id,omitempty" yaml:"layout_id,omitempty"`
	Layout            *StorageLayout               `json:"layout,omitempty" yaml:"layout,omitempty"`
	Volumes           []PortableRestoreVolume      `json:"volumes,omitempty" yaml:"volumes,omitempty"`
	RecipeSHA256      string                       `json:"recipe_sha256" yaml:"recipe_sha256"`
	ID                string                       `json:"id" yaml:"id"`
	ImportID          string                       `json:"import_id" yaml:"import_id"`
	RequestID         string                       `json:"request_id" yaml:"request_id"`
	ActorUID          uint32                       `json:"actor_uid" yaml:"actor_uid"`
	Name              string                       `json:"name" yaml:"name"`
	Archive           runtimebackup.Receipt        `json:"archive" yaml:"archive"`
	RequiredHostBytes int64                        `json:"required_host_bytes" yaml:"required_host_bytes"`
	Stage             string                       `json:"stage" yaml:"stage"`
	Machine           *Machine                     `json:"machine,omitempty" yaml:"machine,omitempty"`
	Root              *RootDisk                    `json:"root,omitempty" yaml:"root,omitempty"`
	Copy              RootCopyEvidence             `json:"copy" yaml:"copy"`
	Preparation       *PortableIdentityPreparation `json:"preparation,omitempty" yaml:"preparation,omitempty"`
	FirstAttemptID    string                       `json:"first_attempt_id,omitempty" yaml:"first_attempt_id,omitempty"`
	SecondAttemptID   string                       `json:"second_attempt_id,omitempty" yaml:"second_attempt_id,omitempty"`
	Identity          *GuestInstanceIdentity       `json:"identity,omitempty" yaml:"identity,omitempty"`
	CreatedAt         time.Time                    `json:"created_at" yaml:"created_at"`
	UpdatedAt         time.Time                    `json:"updated_at" yaml:"updated_at"`
	ErrorCode         string                       `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

func restoreHostBudget(archive runtimebackup.Receipt) (int64, error) {
	if archive.Validate() != nil || archive.Manifest.Schema != 1 && archive.Manifest.Schema != 2 || archive.Manifest.Schema == 1 && len(archive.Manifest.Volumes) != 1 || archive.Manifest.Schema == 2 && len(archive.Manifest.Volumes) < 1 {
		return 0, ErrPortableRestore
	}
	root := archive.Manifest.Volumes[0]
	if root.Bytes < 8<<30 || root.Bytes%(1<<30) != 0 {
		return 0, ErrPortableRestore
	}
	budget := int64(1 << 30)
	for _, v := range archive.Manifest.Volumes {
		if v.Role == "data" && (v.Bytes < 16384 || v.Bytes%16384 != 0) {
			return 0, ErrPortableRestore
		}
		budget += 2 * v.Bytes
	}
	for _, a := range archive.Manifest.Artifacts {
		budget += 3 * a.Bytes
	}
	return budget, nil
}
func restoreMachineSpec(item PortableRestore) MachineSpec {
	m := item.Archive.Manifest
	if len(m.Volumes) == 0 {
		return MachineSpec{}
	}
	diskGiB := m.Volumes[0].Bytes >> 30
	if diskGiB < 8 || diskGiB > 65536 {
		return MachineSpec{}
	}
	return MachineSpec{Purpose: PortableRestorePurpose, GuestIdentity: 1, Name: item.Name, CPUs: m.Machine.CPUs, MemoryMiB: m.Machine.MemoryMiB, DiskGiB: uint32(diskGiB), ImageSHA256: m.Artifacts[0].ManifestSHA256, KernelSHA256: m.Artifacts[1].ManifestSHA256, VMMSHA256: m.Artifacts[2].ManifestSHA256}
}
func validatePortableRestore(item PortableRestore) error {
	budget, err := restoreHostBudget(item.Archive)
	if err != nil || validatePortableRestoreStorage(item) != nil || validatePortableStorageCheck(item) != nil || !artifactDigestPattern.MatchString(item.RecipeSHA256) || item.RequiredHostBytes != budget || !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.ImportID) || !importIDPattern.MatchString(item.RequestID) || !machineNamePattern.MatchString(item.Name) || item.Name == "host" || item.Name == "gateway" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
		return ErrPortableRestore
	}
	switch item.Stage {
	case "extracting", "artifacts", "defining", "preparing", "copying", "identity-preparing", "identity-reboot", "activating", "stopping", "ready":
	default:
		return ErrPortableRestore
	}
	if (item.Stage == "extracting" || item.Stage == "artifacts" || item.Stage == "defining") && (item.Machine != nil || item.Root != nil || item.Copy.Bytes != 0 || item.FirstAttemptID != "" || item.Preparation != nil || item.Identity != nil) {
		return ErrPortableRestore
	}
	if item.FirstAttemptID != "" && !importIDPattern.MatchString(item.FirstAttemptID) || item.SecondAttemptID != "" && !importIDPattern.MatchString(item.SecondAttemptID) {
		return ErrPortableRestore
	}
	if item.Archive.Manifest.Schema == 1 && (item.Copy.WrittenBytes < 0 || item.Copy.WrittenBytes > item.Archive.Manifest.Volumes[0].Bytes) {
		return ErrPortableRestore
	}
	if item.Machine != nil {
		m := item.Machine
		source := item.Archive.Manifest.Machine
		if !importIDPattern.MatchString(m.ID) || m.ID == source.SourceID || m.OwnerUID != item.ActorUID || m.RequestID != item.ID || m.Spec != restoreMachineSpec(item) || m.Architecture != source.Architecture || m.GuestUser != source.GuestUser || m.GuestProtocol != source.GuestProtocol || m.KernelRelease != source.KernelRelease {
			return ErrPortableRestore
		}
	}
	if item.Stage != "extracting" && item.Stage != "artifacts" && item.Stage != "defining" && item.Machine == nil {
		return ErrPortableRestore
	}
	if item.Root != nil {
		r := item.Root
		if item.Machine == nil || r.MachineID != item.Machine.ID || r.ID == item.Archive.Manifest.Volumes[0].ID || !importIDPattern.MatchString(r.ID) || r.Stage != "ready" || r.CapacityBytes != item.Archive.Manifest.Volumes[0].Bytes || !validDiskGUID(r.GUID) || r.GUID == item.Archive.Manifest.Volumes[0].SourceGUID || r.GenerationID != "" {
			return ErrPortableRestore
		}
	}
	if item.Stage == "copying" || item.Stage == "identity-preparing" || item.Stage == "identity-reboot" || item.Stage == "activating" || item.Stage == "stopping" || item.Stage == "ready" {
		if item.Root == nil {
			return ErrPortableRestore
		}
	}
	if item.Archive.Manifest.Schema == 1 && item.Copy.Bytes != 0 && (item.Copy.Bytes != item.Archive.Members[3].Bytes || item.Copy.SHA256 != item.Archive.Members[3].SHA256) {
		return ErrPortableRestore
	}
	if item.Stage == "identity-preparing" || item.Stage == "identity-reboot" || item.Stage == "activating" || item.Stage == "stopping" || item.Stage == "ready" {
		if !item.copiedAllVolumes() {
			return ErrPortableRestore
		}
	}
	if item.Preparation != nil {
		p := item.Preparation
		if item.Root == nil || p.RestoreID != item.ID || p.Source != item.Archive.Manifest.Machine || p.SourceRoot != item.Archive.Manifest.Volumes[0] || p.Binding.MachineID != item.Machine.ID || p.Binding.RootID != item.Root.ID || p.Binding.RootGUID != item.Root.GUID || p.Binding.Name != item.Name || p.Binding.AttemptID != item.FirstAttemptID || p.Binding.RecipeSHA256 != item.RecipeSHA256 || !bootIDPattern.MatchString(p.Binding.HostBootID) || !importIDPattern.MatchString(p.Binding.InvocationID) || !bootIDPattern.MatchString(p.Binding.GuestBootID) || !importIDPattern.MatchString(p.OldMachineID) || p.OldMachineID == "00000000000000000000000000000000" || len(p.OldPublicKeys) != 0 && len(p.OldPublicKeys) != 3 {
			return ErrPortableRestore
		}
		for _, kind := range []string{"rsa", "ecdsa", "ed25519"} {
			if len(p.OldPublicKeys) != 0 && !artifactDigestPattern.MatchString(p.OldPublicKeys[kind]) {
				return ErrPortableRestore
			}
		}
	}
	if item.Stage == "identity-reboot" || item.Stage == "activating" || item.Stage == "stopping" || item.Stage == "ready" {
		if item.Preparation == nil {
			return ErrPortableRestore
		}
	}
	if item.Identity != nil {
		if validateInstanceIdentity(*item.Identity) != nil || item.Root == nil || item.Preparation == nil || item.Identity.Binding != (GuestInstanceBinding{MachineID: item.Machine.ID, RootID: item.Root.ID, RootGUID: item.Root.GUID, Name: item.Name}) || item.Identity.GuestMachineID == item.Preparation.OldMachineID {
			return ErrPortableRestore
		}
		for k, value := range item.Preparation.OldPublicKeys {
			if item.Identity.PublicKeys[k] == value {
				return ErrPortableRestore
			}
		}
	}
	if item.Stage == "stopping" || item.Stage == "ready" {
		if item.Identity == nil || !importIDPattern.MatchString(item.SecondAttemptID) || item.SecondAttemptID == item.FirstAttemptID {
			return ErrPortableRestore
		}
	}
	return nil
}
func scanPortableRestore(row interface{ Scan(...any) error }) (PortableRestore, error) {
	var item PortableRestore
	var id, source, request, name, stage string
	var machine, layout sql.NullString
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &source, &actor, &request, &name, &machine, &stage, &raw, &layout); err != nil {
		return item, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&item) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || item.LayoutID != layout.String || layout.Valid != (item.LayoutID != "") || validatePortableRestore(item) != nil || item.ID != id || item.ImportID != source || item.RequestID != request || item.ActorUID != actor || item.Name != name || item.Stage != stage || machine.Valid != (item.Machine != nil) || item.Machine != nil && item.Machine.ID != machine.String {
		return item, ErrPortableRestore
	}
	return item, nil
}
func (r *Registry) portableRestore(ctx context.Context, id string, actor uint32) (PortableRestore, error) {
	if !importIDPattern.MatchString(id) {
		return PortableRestore{}, ErrStorageRequest
	}
	return scanPortableRestore(r.db.QueryRowContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE id=? AND actor_uid=?", id, actor))
}
func (r *Registry) PortableRestores(ctx context.Context, actor uint32) ([]PortableRestore, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE actor_uid=? ORDER BY id", actor)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []PortableRestore{}
	for rows.Next() {
		item, err := scanPortableRestore(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) savePortableRestore(ctx context.Context, item PortableRestore) error {
	raw, err := portableRestoreRecord(item)
	if err != nil {
		return err
	}
	var machine any
	if item.Machine != nil {
		machine = item.Machine.ID
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE portable_restores SET machine_id=?,stage=?,record=? WHERE id=? AND storage_layout_id IS ?", machine, item.Stage, raw, item.ID, nullableGeneration(item.LayoutID))
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	if err := savePortableRestoreVolumes(ctx, tx, item); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Registry) reservePortableRestore(ctx context.Context, request PortableRestoreRequest, actor uint32) (PortableRestore, error) {
	if !importIDPattern.MatchString(request.RequestID) || !importIDPattern.MatchString(request.ImportID) || !machineNamePattern.MatchString(request.Name) || request.Name == "host" || request.Name == "gateway" {
		return PortableRestore{}, ErrStorageRequest
	}
	prior, err := scanPortableRestore(r.db.QueryRowContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE actor_uid=? AND request_id=?", actor, request.RequestID))
	if err == nil {
		if err := r.restoreCancellationBusy(ctx, prior.ID); err != nil {
			return PortableRestore{}, err
		}
		if prior.ImportID != request.ImportID || prior.Name != request.Name || !matchesRestoreStorageRequest(prior.Archive, request) {
			return prior, ErrPortableRestore
		}
		return prior, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return prior, err
	}
	source, err := r.portableImport(ctx, request.ImportID, actor)
	if err != nil || source.Stage != "ready" || !matchesRestoreStorageRequest(source.Archive, request) {
		return prior, errors.Join(ErrPortableRestore, err)
	}
	budget, err := restoreHostBudget(source.Archive)
	if err != nil {
		return prior, err
	}
	if err := r.requireArchiveSpace(ctx, budget, "", "", ""); err != nil {
		return prior, err
	}
	id, err := newResourceID()
	if err != nil {
		return prior, err
	}
	now := time.Now().UTC()
	recipeSum := sha256.Sum256([]byte(portableIdentityProgram))
	item := PortableRestore{RecipeSHA256: hex.EncodeToString(recipeSum[:]), ID: id, ImportID: source.ID, RequestID: request.RequestID, ActorUID: actor, Name: request.Name, Archive: source.Archive, Stage: "extracting", RequiredHostBytes: budget, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return PortableRestore{}, err
	}
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "INSERT INTO portable_restores(id,import_id,actor_uid,request_id,name,stage,record) VALUES(?,?,?,?,?,'extracting',?)", id, source.ID, actor, request.RequestID, request.Name, raw)
	if err != nil {
		return PortableRestore{}, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_names(name,restore_id) VALUES(?,?)", request.Name, id); err != nil {
		return PortableRestore{}, errors.Join(ErrDefinitionConflict, err)
	}
	if err := tx.Commit(); err != nil {
		return PortableRestore{}, err
	}
	return item, nil
}
func (r *Registry) portableRestoreBusy(ctx context.Context, id string) error {
	var total, ready int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*),coalesce(sum(stage='ready'),0) FROM portable_restores WHERE machine_id=?", id).Scan(&total, &ready); err != nil {
		return err
	}
	if total > 0 && ready != 1 {
		return fmt.Errorf("%w: destination is held by portable restoration", ErrPortableRestore)
	}
	if ready == 1 {
		retained, err := scanPortableRestore(r.db.QueryRowContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE machine_id=?", id))
		if err != nil {
			return portableRestoreError(err)
		}
		if err := r.checkPortableRelation(ctx, retained); err != nil {
			return err
		}
	}
	if total == 0 {
		var count int
		if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM machines WHERE id=? AND json_extract(spec,'$.purpose')=?", id, PortableRestorePurpose).Scan(&count); err != nil {
			return err
		}
		if count != 0 {
			return fmt.Errorf("%w: destination has no retained restoration owner", ErrPortableRestore)
		}
	}
	return nil
}

func (r *Registry) definePortableMachine(ctx context.Context, item PortableRestore) (PortableRestore, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	defined, err := r.defineMachineTx(ctx, tx, DefineMachineRequest{RequestID: item.ID, Spec: restoreMachineSpec(item)}, item.ActorUID)
	if err != nil {
		return item, err
	}
	item.Machine = &defined.Machine
	if err := planPortableRestoreStorage(&item); err != nil {
		return item, err
	}
	item.Stage = "preparing"
	item.UpdatedAt = time.Now().UTC()
	if validatePortableRestore(item) != nil {
		return item, ErrPortableRestore
	}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	result, err := tx.ExecContext(ctx, "UPDATE portable_restores SET machine_id=?,stage=?,record=?,storage_layout_id=? WHERE id=? AND stage='defining'", item.Machine.ID, item.Stage, raw, nullableGeneration(item.LayoutID), item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return item, err
	}
	if err := insertPortableRestoreVolumes(ctx, tx, item); err != nil {
		return item, err
	}
	return item, tx.Commit()
}
func (r *Registry) checkPortableRelation(ctx context.Context, item PortableRestore) error {
	if err := r.checkPortableRestoreMembers(ctx, item); err != nil {
		return err
	}
	source, err := r.portableImport(ctx, item.ImportID, item.ActorUID)
	if err != nil || source.Stage != "ready" || !reflect.DeepEqual(source.Archive, item.Archive) {
		return errors.Join(ErrPortableRestore, err)
	}
	if item.Machine != nil {
		current, err := r.Machine(ctx, item.Machine.ID)
		if err != nil || !reflect.DeepEqual(current, *item.Machine) {
			return errors.Join(ErrPortableRestore, err)
		}
	}
	if item.StorageCheck != nil {
		attempt, err := r.launchAttempt(ctx, item.SecondAttemptID)
		if err != nil {
			return err
		}
		expected := copiedStorageCheckInput(item.Layout, attempt)
		expected.Binding.RecipeSHA256 = item.StorageCheck.Binding.RecipeSHA256
		if expected.Binding != item.StorageCheck.Binding || expected.StorageSHA256 != item.StorageCheck.StorageSHA256 {
			return ErrPortableRestore
		}
	}
	return nil
}
