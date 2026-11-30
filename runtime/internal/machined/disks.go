package machined

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

const diskPrepareTimeout = 15 * time.Minute

// ImageTemplate describes a checked, immutable image volume and its snapshot.
// A ready template is never populated again.
type ImageTemplate struct {
	ID            string            `json:"id" yaml:"id"`
	StoreID       string            `json:"store_id" yaml:"store_id"`
	ImageSHA256   string            `json:"image_sha256" yaml:"image_sha256"`
	Source        runtimeimage.File `json:"source" yaml:"source"`
	CapacityBytes int64             `json:"capacity_bytes" yaml:"capacity_bytes"`
	Stage         string            `json:"stage" yaml:"stage"`
	GUID          string            `json:"guid,omitempty" yaml:"guid,omitempty"`
	SnapshotGUID  string            `json:"snapshot_guid,omitempty" yaml:"snapshot_guid,omitempty"`
	ActorUID      uint32            `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt     time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at" yaml:"updated_at"`
	ErrorCode     string            `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type RootDisk struct {
	CloneSource   VolumeCloneOrigin `json:"clone_source,omitzero" yaml:"clone_source,omitempty"`
	ID            string            `json:"id" yaml:"id"`
	MachineID     string            `json:"machine_id" yaml:"machine_id"`
	StoreID       string            `json:"store_id" yaml:"store_id"`
	GenerationID  string            `json:"generation_id,omitempty" yaml:"generation_id,omitempty"`
	TemplateID    string            `json:"template_id" yaml:"template_id"`
	CapacityBytes int64             `json:"capacity_bytes" yaml:"capacity_bytes"`
	Stage         string            `json:"stage" yaml:"stage"`
	GUID          string            `json:"guid,omitempty" yaml:"guid,omitempty"`
	OriginGUID    string            `json:"origin_guid" yaml:"origin_guid"`
	ActorUID      uint32            `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt     time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at" yaml:"updated_at"`
	ErrorCode     string            `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type diskVolume struct {
	GUID         string
	Bytes        int64
	Readonly     bool
	SnapshotGUID string
	OriginGUID   string
}
type diskSource struct {
	Directory string
	File      runtimeimage.File
}

type volumeAccess uint8

const (
	volumeReadExclusive volumeAccess = iota + 1
	volumeWriteShared
	volumeWriteExclusive
)

// diskHost owns native volume effects, not their intent or publication.
type diskHost interface {
	ReviewGenerationRetirement(context.Context, GenerationRetirementPlan) ([]StorageCleanupObject, error)
	RemoveGenerationRetirement(context.Context, GenerationRetirementPlan) error
	InspectCleanData(context.Context, StoragePool, DataVolume) (CleanRoot, error)
	VerifyStorageGeneration(context.Context, StoragePool, DiskGeneration) error
	CreateStorageSnapshot(context.Context, StoragePool, DiskGeneration, int) (string, error)
	InspectStorageSnapshot(context.Context, StoragePool, DiskGeneration, int) (string, error)
	StorageGUIDs(context.Context, StoragePool) (map[string]bool, error)
	PrepareDataVolume(context.Context, StoragePool, DataVolume) (diskVolume, error)
	InspectDataVolume(context.Context, StoragePool, DataVolume) (diskVolume, error)
	VerifyCheckpointRoot(context.Context, StoragePool, RootCheckpoint) error
	ReviewStorageCleanup(context.Context, StorageCleanupPlan) ([]StorageCleanupObject, error)
	RemoveStorageCleanup(context.Context, StorageCleanupPlan, []StorageCleanupObject) error
	InspectStorageCleanupAbsent(context.Context, StorageCleanupPlan) error
	CopyPortableRoot(context.Context, StoragePool, diskOrigin, RootDisk, *os.File, string) (RootCopyEvidence, error)
	PortableRootAllocated(context.Context, StoragePool, diskOrigin, RootDisk) (uint64, error)
	CopyPortableData(context.Context, StoragePool, DataVolume, *os.File, string) (RootCopyEvidence, error)
	PortableDataAllocated(context.Context, StoragePool, DataVolume) (uint64, error)
	PrepareExportSource(context.Context, StoragePool, PortableExport, int) (checkpointReaderState, error)
	CopyExportVolume(context.Context, StoragePool, PortableExport, int, *os.File) (RootCopyEvidence, error)
	CleanupExportSource(context.Context, StoragePool, PortableExport, int) error
	InspectStorageLayout(context.Context, StoragePool, storageInspection) error
	InspectCleanRoot(context.Context, StoragePool, diskOrigin, RootDisk) (CleanRoot, error)
	CreateTemplate(context.Context, StoragePool, ImageTemplate) (diskVolume, error)
	PopulateTemplate(context.Context, StoragePool, ImageTemplate, diskSource) error
	SealTemplate(context.Context, StoragePool, ImageTemplate) (diskVolume, error)
	InspectTemplate(context.Context, StoragePool, ImageTemplate) (diskVolume, error)
	CloneRoot(context.Context, StoragePool, diskOrigin, RootDisk) (diskVolume, error)
	GrowRoot(context.Context, StoragePool, diskOrigin, RootDisk) (diskVolume, error)
	InspectRoot(context.Context, StoragePool, diskOrigin, RootDisk) (diskVolume, error)
	CreateCheckpoint(context.Context, StoragePool, diskOrigin, RootCheckpoint) (string, error)
	InspectCheckpoint(context.Context, StoragePool, RootCheckpoint) (string, error)
	PrepareRestoreSource(context.Context, StoragePool, diskOrigin, RootRestore) (checkpointReaderState, error)
	CopyRestoredRoot(context.Context, StoragePool, diskOrigin, RootRestore) (RootCopyEvidence, error)
	CleanupRestoreSource(context.Context, StoragePool, RootRestore) error
}

func newResourceID() (string, error) {
	data := make([]byte, 16)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return hex.EncodeToString(data), nil
}

func validDiskGUID(value string) bool { guid, err := zfsNumber(value); return err == nil && guid != 0 }

func (r *Registry) PrepareRootDisk(ctx context.Context, machineID string, actor uint32) (RootDisk, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if err := r.builderStorageBusy(ctx, machineID); err != nil {
		return RootDisk{}, err
	}
	if err := r.generationCloneBusy(ctx, machineID); err != nil {
		return RootDisk{}, err
	}
	if err := r.portableRestoreBusy(ctx, machineID); err != nil {
		return RootDisk{}, err
	}
	return r.prepareRootDiskLocked(ctx, machineID, actor)
}

func (r *Registry) prepareRootDiskLocked(ctx context.Context, machineID string, actor uint32) (RootDisk, error) {
	return r.prepareRootDiskIDLocked(ctx, machineID, actor, "")
}

func (r *Registry) prepareRootDiskIDLocked(ctx context.Context, machineID string, actor uint32, expectedID string) (RootDisk, error) {
	if expectedID != "" && !importIDPattern.MatchString(expectedID) {
		return RootDisk{}, ErrPortableRestore
	}
	if err := r.preparationBusy(ctx, machineID); err != nil {
		return RootDisk{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return RootDisk{}, err
	}
	machine, err := r.Machine(ctx, machineID)
	if err != nil {
		return RootDisk{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil {
		return RootDisk{}, err
	}
	if store == nil || store.Stage != "ready" {
		return RootDisk{}, fmt.Errorf("%w: prepare the owned pool first", ErrStorageUnavailable)
	}
	root, err := r.rootDisk(ctx, machineID)
	if err != nil {
		return RootDisk{}, err
	}
	if root != nil && (root.GenerationID != machine.Spec.GenerationID || expectedID != "" && root.ID != expectedID) {
		return RootDisk{}, ErrStorageConflict
	}
	if root != nil && root.Stage == "ready" {
		_, err := r.inspectRootLineage(ctx, machine, *store, *root)
		return *root, err
	}
	if machine.Spec.GenerationID != "" {
		origin, err := r.resolveDesiredOrigin(ctx, machine, *store)
		if err != nil {
			return RootDisk{}, err
		}
		return r.prepareRootFromOrigin(ctx, machine, *store, origin, root, actor, expectedID)
	}
	source, template, err := r.bootstrapTemplate(ctx, machine, *store)
	if err != nil {
		return RootDisk{}, err
	}
	capacity := int64(machine.Spec.DiskGiB) << 30
	if root != nil {
		if err := checkRootOrigin(machine, *store, template, *root); err != nil {
			return RootDisk{}, err
		}
	}
	if machine.State != "defined" {
		return RootDisk{}, errors.New("unfinished root disk cannot change an active machine")
	}
	if capacity > int64(store.Request.CapacityGiB)<<30 {
		return RootDisk{}, fmt.Errorf("%w: root capacity exceeds the pool capacity", ErrStorageUnavailable)
	}
	// Initial preparation may import the known pool. Ready-disk retries above
	// only inspect, so they cannot reinitialise a disk already used by a guest.
	resumed, err := r.resumeStorage(ctx, *store)
	if err != nil {
		return RootDisk{}, err
	}
	store = &resumed
	if template == nil {
		id, err := newResourceID()
		if err != nil {
			return RootDisk{}, err
		}
		now := time.Now().UTC()
		template = &ImageTemplate{ID: id, StoreID: store.ID, ImageSHA256: machine.Spec.ImageSHA256, Source: source.File,
			CapacityBytes: (source.File.Bytes + 16383) / 16384 * 16384, Stage: "planned", ActorUID: actor, CreatedAt: now, UpdatedAt: now}
		payload, err := json.Marshal(template)
		if err != nil {
			return RootDisk{}, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO image_templates(id,pool_id,image_digest,record) VALUES(?,?,?,?)", id, store.ID, template.ImageSHA256, payload); err != nil {
			return RootDisk{}, err
		}
	}
	if err := r.prepareTemplate(ctx, *store, template, source); err != nil {
		return RootDisk{}, err
	}
	return r.prepareRootFromOrigin(ctx, machine, *store, diskOrigin{ImageTemplate: *template}, root, actor, expectedID)
}

func nullableGeneration(id string) any {
	if id == "" {
		return nil
	}
	return id
}

func (r *Registry) prepareRootFromOrigin(ctx context.Context, machine Machine, store StoragePool, origin diskOrigin, root *RootDisk, actor uint32, expectedID string) (RootDisk, error) {
	capacity := int64(machine.Spec.DiskGiB) << 30
	if capacity > int64(store.Request.CapacityGiB)<<30 {
		return RootDisk{}, ErrStorageUnavailable
	}
	if root == nil {
		id, err := expectedID, error(nil)
		if id == "" {
			id, err = newResourceID()
		}
		if err != nil {
			return RootDisk{}, err
		}
		now := time.Now().UTC()
		root = &RootDisk{CloneSource: origin.CloneSource, ID: id, MachineID: machine.ID, StoreID: store.ID, TemplateID: origin.ID, GenerationID: origin.GenerationID, CapacityBytes: capacity, Stage: "planned", OriginGUID: origin.snapshotGUID(), ActorUID: actor, CreatedAt: now, UpdatedAt: now}
		payload, err := json.Marshal(root)
		if err != nil {
			return RootDisk{}, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO root_disks(id,machine_id,template_id,record,generation_id) VALUES(?,?,?,?,?)", id, machine.ID, origin.ID, payload, nullableGeneration(origin.GenerationID)); err != nil {
			return RootDisk{}, err
		}
	}
	if err := checkResolvedRoot(machine, store, origin, *root); err != nil {
		return RootDisk{}, err
	}
	return r.prepareRoot(ctx, store, origin, *root)
}

func (r *Registry) prepareTemplate(ctx context.Context, store StoragePool, template *ImageTemplate, source diskSource) error {
	fail := func(cause error) error {
		var journal *storageJournalError
		if errors.As(cause, &journal) {
			return cause
		}
		template.ErrorCode = "image-template-failed"
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(fmt.Errorf("%w: %w", ErrStorageUnavailable, cause), r.saveTemplate(cleanup, template))
	}
	if template.Stage == "ready" {
		observed, err := r.diskHost.InspectTemplate(ctx, store, *template)
		if err != nil {
			return fail(err)
		}
		if err := checkTemplateObservation(*template, observed); err != nil {
			return fail(err)
		}
		return nil
	}
	if template.Stage == "planned" {
		observation, err := r.diskHost.CreateTemplate(ctx, store, *template)
		if err != nil {
			return fail(err)
		}
		if !validDiskGUID(observation.GUID) || observation.Bytes != template.CapacityBytes || observation.Readonly {
			return fail(errors.New("invalid new template volume"))
		}
		template.GUID, template.Stage, template.ErrorCode = observation.GUID, "created", ""
		if err := r.saveTemplate(ctx, template); err != nil {
			return fail(err)
		}
	}
	if template.Stage == "created" {
		if err := r.diskHost.PopulateTemplate(ctx, store, *template, source); err != nil {
			return fail(err)
		}
		template.Stage, template.ErrorCode = "copied", ""
		if err := r.saveTemplate(ctx, template); err != nil {
			return fail(err)
		}
	}
	observation, err := r.diskHost.SealTemplate(ctx, store, *template)
	if err != nil {
		return fail(err)
	}
	if observation.GUID != template.GUID || observation.Bytes != template.CapacityBytes || !observation.Readonly || !validDiskGUID(observation.SnapshotGUID) {
		return fail(errors.New("invalid sealed template identity"))
	}
	template.SnapshotGUID, template.Stage, template.ErrorCode = observation.SnapshotGUID, "ready", ""
	return r.saveTemplate(ctx, template)
}

func (r *Registry) prepareRoot(ctx context.Context, store StoragePool, template diskOrigin, root RootDisk) (RootDisk, error) {
	fail := func(cause error) (RootDisk, error) {
		var journal *storageJournalError
		if errors.As(cause, &journal) {
			return root, cause
		}
		root.ErrorCode = "root-disk-failed"
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return root, errors.Join(fmt.Errorf("%w: %w", ErrStorageUnavailable, cause), r.saveRootDisk(cleanup, &root))
	}
	if root.StoreID != store.ID || root.TemplateID != template.ID || root.OriginGUID != template.snapshotGUID() || root.GenerationID != template.GenerationID || root.CloneSource != template.CloneSource {
		return fail(errors.New("root disk origin changed"))
	}
	if root.Stage == "planned" {
		observation, err := r.diskHost.CloneRoot(ctx, store, template, root)
		if err != nil {
			return fail(err)
		}
		if !validDiskGUID(observation.GUID) || observation.OriginGUID != root.OriginGUID || observation.Readonly || observation.Bytes < template.capacityBytes() || observation.Bytes > root.CapacityBytes {
			return fail(errors.New("invalid new root clone"))
		}
		root.GUID, root.Stage, root.ErrorCode = observation.GUID, "cloned", ""
		if err := r.saveRootDisk(ctx, &root); err != nil {
			return fail(err)
		}
	}
	observation, err := r.diskHost.GrowRoot(ctx, store, template, root)
	if err != nil {
		return fail(err)
	}
	if err := checkRootObservation(root, observation); err != nil {
		return fail(err)
	}
	root.Stage, root.ErrorCode = "ready", ""
	if err := r.saveRootDisk(ctx, &root); err != nil {
		return root, err
	}
	return root, nil
}

func checkRootObservation(root RootDisk, observation diskVolume) error {
	if observation.GUID != root.GUID || observation.Bytes != root.CapacityBytes || observation.Readonly || observation.OriginGUID != root.OriginGUID {
		return errors.New("root disk identity, capacity or origin changed")
	}
	return nil
}

func checkTemplateObservation(template ImageTemplate, observed diskVolume) error {
	if observed.GUID != template.GUID || observed.SnapshotGUID != template.SnapshotGUID || !observed.Readonly || observed.Bytes != template.CapacityBytes {
		return errors.New("immutable image template identity changed")
	}
	return nil
}

func (r *Registry) diskImageSource(ctx context.Context, machine Machine) (diskSource, error) {
	var payload []byte
	if err := r.db.QueryRowContext(ctx, "SELECT description FROM artifacts WHERE kind='image' AND digest=?", machine.Spec.ImageSHA256).Scan(&payload); err != nil {
		return diskSource{}, err
	}
	var description runtimeimage.Description
	if err := json.Unmarshal(payload, &description); err != nil {
		return diskSource{}, err
	}
	if description.Kind != runtimeimage.ImageKind || description.ManifestSHA256 != machine.Spec.ImageSHA256 {
		return diskSource{}, errors.New("image receipt identity changed")
	}
	object, err := artifactObject(description)
	if err != nil {
		return diskSource{}, err
	}
	directory := filepath.Join(r.directory, "artifacts", object)
	bundle, err := runtimeimage.ReadBundle(directory, runtimeimage.ImageKind)
	if err != nil {
		return diskSource{}, err
	}
	description = bundle.Description()
	if description.ManifestSHA256 != machine.Spec.ImageSHA256 || description.Architecture != machine.Architecture || description.GuestUser != machine.GuestUser {
		return diskSource{}, errors.New("retained bootstrap image differs from machine definition")
	}
	for _, file := range description.Files {
		if file.Path == "rootfs.ext4" {
			return diskSource{Directory: directory, File: file}, nil
		}
	}
	return diskSource{}, errors.New("image has no root filesystem")
}

func (r *Registry) imageTemplate(ctx context.Context, store, image string) (*ImageTemplate, error) {
	var id string
	var payload []byte
	if err := r.db.QueryRowContext(ctx, "SELECT id,record FROM image_templates WHERE pool_id=? AND image_digest=?", store, image).Scan(&id, &payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var template ImageTemplate
	if err := json.Unmarshal(payload, &template); err != nil {
		return nil, err
	}
	if template.ID != id || template.StoreID != store || template.ImageSHA256 != image || !importIDPattern.MatchString(template.ID) || template.Source.Path != "rootfs.ext4" || !artifactDigestPattern.MatchString(template.Source.SHA256) || template.Source.Bytes <= 0 || template.Source.Bytes > 8<<30 || template.CapacityBytes != (template.Source.Bytes+16383)/16384*16384 {
		return nil, errors.New("invalid stored image template")
	}
	switch template.Stage {
	case "planned":
	case "created", "copied":
		if !validDiskGUID(template.GUID) {
			return nil, errors.New("invalid template GUID")
		}
	case "ready":
		if !validDiskGUID(template.GUID) || !validDiskGUID(template.SnapshotGUID) {
			return nil, errors.New("invalid immutable template identity")
		}
	default:
		return nil, errors.New("invalid template stage")
	}
	return &template, nil
}

func (r *Registry) rootDisk(ctx context.Context, machine string) (*RootDisk, error) {
	var id, template string
	var generation sql.NullString
	var payload []byte
	if err := r.db.QueryRowContext(ctx, "SELECT id,template_id,record,generation_id FROM root_disks WHERE machine_id=?", machine).Scan(&id, &template, &payload, &generation); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var root RootDisk
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&root) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		return nil, ErrStorageConflict
	}
	if validateCloneOrigin(root.CloneSource) != nil || root.CloneSource != (VolumeCloneOrigin{}) && (root.CloneSource.Position != 0 || root.CloneSource.SnapshotGUID != root.OriginGUID || root.CloneSource.Bytes != root.CapacityBytes) || root.GenerationID != generation.String || root.GenerationID != "" && !importIDPattern.MatchString(root.GenerationID) || root.ID != id || root.TemplateID != template || root.MachineID != machine || !importIDPattern.MatchString(root.ID) || !importIDPattern.MatchString(root.StoreID) || !importIDPattern.MatchString(root.TemplateID) || root.CapacityBytes < 8<<30 || root.CapacityBytes > 65536<<30 || !validDiskGUID(root.OriginGUID) {
		return nil, errors.New("invalid stored root disk")
	}
	switch root.Stage {
	case "planned":
	case "cloned", "ready":
		if !validDiskGUID(root.GUID) {
			return nil, errors.New("invalid root disk GUID")
		}
	default:
		return nil, errors.New("invalid root disk stage")
	}
	return &root, nil
}

func (r *Registry) saveTemplate(ctx context.Context, template *ImageTemplate) error {
	template.UpdatedAt = time.Now().UTC()
	payload, err := json.Marshal(template)
	if err != nil {
		return &storageJournalError{err}
	}
	result, err := r.db.ExecContext(ctx, "UPDATE image_templates SET record=? WHERE id=?", payload, template.ID)
	return diskJournalResult(result, err)
}
func (r *Registry) saveRootDisk(ctx context.Context, root *RootDisk) error {
	root.UpdatedAt = time.Now().UTC()
	payload, err := json.Marshal(root)
	if err != nil {
		return &storageJournalError{err}
	}
	result, err := r.db.ExecContext(ctx, "UPDATE root_disks SET record=? WHERE id=?", payload, root.ID)
	return diskJournalResult(result, err)
}
func diskJournalResult(result sql.Result, err error) error {
	if err != nil {
		return &storageJournalError{err}
	}
	count, err := result.RowsAffected()
	if err != nil {
		return &storageJournalError{err}
	}
	if count != 1 {
		return &storageJournalError{errors.New("disk preparation intent disappeared")}
	}
	return nil
}

func (r *Registry) RootDisks(ctx context.Context) ([]RootDisk, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT machine_id FROM root_disks ORDER BY machine_id")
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
	result := []RootDisk{}
	for _, id := range ids {
		root, err := r.rootDisk(ctx, id)
		if err != nil {
			return nil, err
		}
		result = append(result, *root)
	}
	return result, nil
}

// Interrupted preparation remains explicit and retryable. Startup does not
// overwrite an incomplete disk or perform a long image copy before serving.
func (r *Registry) RecoverDiskPreparations(ctx context.Context) error {
	_, err := r.db.ExecContext(ctx, `UPDATE image_templates SET record=json_set(record,'$.error_code','preparation-interrupted') WHERE json_extract(record,'$.stage')!='ready';
 UPDATE root_disks SET record=json_set(record,'$.error_code','preparation-interrupted') WHERE json_extract(record,'$.stage')!='ready';`)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE root_checkpoints SET record=json_set(record,'$.error_code','checkpoint-interrupted','$.updated_at',?) WHERE stage='planned'", time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE root_restores SET record=json_set(record,'$.error_code','root-restore-interrupted','$.updated_at',?) WHERE stage NOT IN ('ready','abandoned')", time.Now().UTC().Format(time.RFC3339Nano))
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, "UPDATE portable_exports SET record=json_set(record,'$.error_code','portable-export-interrupted','$.updated_at',?) WHERE stage<>'ready'", time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (r *Registry) DiskInventory(ctx context.Context) (DiskInventory, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT pool_id,image_digest FROM image_templates ORDER BY id")
	if err != nil {
		return DiskInventory{}, err
	}
	var keys [][2]string
	for rows.Next() {
		var key [2]string
		if err := rows.Scan(&key[0], &key[1]); err != nil {
			_ = rows.Close()
			return DiskInventory{}, err
		}
		keys = append(keys, key)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return DiskInventory{}, err
	}
	inventory := DiskInventory{Templates: []ImageTemplate{}}
	for _, key := range keys {
		template, err := r.imageTemplate(ctx, key[0], key[1])
		if err != nil {
			return DiskInventory{}, err
		}
		inventory.Templates = append(inventory.Templates, *template)
	}
	inventory.Roots, err = r.RootDisks(ctx)
	return inventory, err
}
