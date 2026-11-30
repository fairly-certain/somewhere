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

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimeimage"
)

var ErrBuilderStorage = errors.New("builder storage requires an unchanged request, exclusive boot and checked filesystems; inspect or retry the retained operation")

// builderStorageStep names each step of fresh builder storage, in order.
type builderStorageStep uint8

const (
	builderStepRequest builderStorageStep = iota + 1
	builderStepOperation
	builderStepImageAdmission
	builderStepReserve
	builderStepAllocate
	builderStepInitializeBoot
	builderStepInitialize
	builderStepReboot
	builderStepVerifyBoot
	builderStepVerify
	builderStepStop
)

var builderStorageStepNames = [...]string{
	builderStepRequest:        "request",
	builderStepOperation:      "operation",
	builderStepImageAdmission: "image-admission",
	builderStepReserve:        "reserve",
	builderStepAllocate:       "allocate",
	builderStepInitializeBoot: "initialize-boot",
	builderStepInitialize:     "initialize",
	builderStepReboot:         "reboot",
	builderStepVerifyBoot:     "verify-boot",
	builderStepVerify:         "verify",
	builderStepStop:           "stop",
}

func (s builderStorageStep) String() string {
	if int(s) < len(builderStorageStepNames) && builderStorageStepNames[s] != "" {
		return builderStorageStepNames[s]
	}
	return "unknown"
}
func (builderStorageStep) runtimeStep() {}

var builderStorageProfileJSON = baseverify.ApplicationStorageProfile()

type builderStorageProfileSpec struct {
	Roles       map[string]string `json:"roles"`
	MaskedUnits []string          `json:"masked_units"`
	WriterNames []string          `json:"writer_names"`
}

var builderStorageProfile = func() builderStorageProfileSpec {
	var profile builderStorageProfileSpec
	if err := json.Unmarshal([]byte(builderStorageProfileJSON), &profile); err != nil {
		panic(err)
	}
	return profile
}()

var builderStorageRoles = builderStorageProfile.Roles

type BuilderStorageDisk struct {
	Key           string `json:"key" yaml:"key"`
	CapacityBytes int64  `json:"capacity_bytes" yaml:"capacity_bytes"`
}
type BuilderStorageRequest struct {
	ImagePolicy string               `json:"image_policy,omitempty" yaml:"image_policy,omitempty"`
	Profile     string               `json:"profile,omitempty" yaml:"profile,omitempty"`
	RequestID   string               `json:"request_id" yaml:"request_id"`
	Spec        MachineSpec          `json:"spec" yaml:"spec"`
	Data        []BuilderStorageDisk `json:"data,omitempty" yaml:"data,omitempty"`
}
type BuilderFilesystem struct {
	VolumeID string `json:"volume_id" yaml:"volume_id"`
	Key      string `json:"key" yaml:"key"`
	Bytes    int64  `json:"bytes" yaml:"bytes"`
	UUID     string `json:"uuid" yaml:"uuid"`
	Target   string `json:"target" yaml:"target"`
}
type BuilderStorageBoot struct {
	Phase     string                 `json:"phase" yaml:"phase"`
	RequestID string                 `json:"request_id" yaml:"request_id"`
	AttemptID string                 `json:"attempt_id,omitempty" yaml:"attempt_id,omitempty"`
	Receipt   *BuilderStorageReceipt `json:"receipt,omitempty" yaml:"receipt,omitempty"`
}
type BuilderStorageReceipt struct {
	Binding       GuestActivationBinding  `json:"binding" yaml:"binding"`
	OwnerID       string                  `json:"owner_id" yaml:"owner_id"`
	Action        string                  `json:"action" yaml:"action"`
	StorageSHA256 string                  `json:"storage_sha256" yaml:"storage_sha256"`
	Devices       []PortableStorageDevice `json:"devices" yaml:"devices"`
	Filesystems   []BuilderFilesystem     `json:"filesystems" yaml:"filesystems"`
}

// BuilderStorage creates its own fresh builder. It cannot adopt an existing
// machine, even a protected builder. Filesystem IDs precede all allocation and
// formatting effects. Generic root/data owners retain native acknowledgements.
type BuilderStorage struct {
	Image        *runtimeimage.ReusableImage `json:"image,omitempty" yaml:"image,omitempty"`
	ID           string                      `json:"id" yaml:"id"`
	ActorUID     uint32                      `json:"actor_uid" yaml:"actor_uid"`
	Request      BuilderStorageRequest       `json:"request" yaml:"request"`
	Machine      Machine                     `json:"machine" yaml:"machine"`
	StoreID      string                      `json:"store_id" yaml:"store_id"`
	LayoutID     string                      `json:"layout_id" yaml:"layout_id"`
	VolumeIDs    []string                    `json:"volume_ids" yaml:"volume_ids"`
	Filesystems  []BuilderFilesystem         `json:"filesystems" yaml:"filesystems"`
	Stage        string                      `json:"stage" yaml:"stage"`
	Root         *RootDisk                   `json:"root,omitempty" yaml:"root,omitempty"`
	Data         []DataVolume                `json:"data,omitempty" yaml:"data,omitempty"`
	Layout       *StorageLayout              `json:"layout,omitempty" yaml:"layout,omitempty"`
	Boots        []BuilderStorageBoot        `json:"boots,omitempty" yaml:"boots,omitempty"`
	RecipeSHA256 string                      `json:"recipe_sha256" yaml:"recipe_sha256"`
	CreatedAt    time.Time                   `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time                   `json:"updated_at" yaml:"updated_at"`
	ErrorCode    string                      `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

func validateBuilderStorageRequest(q BuilderStorageRequest) error {
	if q.ImagePolicy != "" && (q.Profile != ReusableBuilderProfile || q.ImagePolicy != runtimeimage.ReusableImagePolicy) {
		return errors.Join(ErrBuilderStorage, errors.New("image policy "+q.ImagePolicy+" needs the reusable profile and policy "+runtimeimage.ReusableImagePolicy))
	}
	if q.Profile != "" && (q.Profile != ReusableBuilderProfile || q.Spec.GenerationID != "") {
		return errors.Join(ErrBuilderStorage, errors.New("profile "+q.Profile+" is unknown or names a source generation"))
	}
	if validateDefinition(DefineMachineRequest{RequestID: q.RequestID, Spec: q.Spec}) != nil || q.Spec.Name == "host" || q.Spec.Name == "gateway" || len(q.Data) > len(builderStorageRoles) {
		return errors.Join(ErrBuilderStorage, errors.New("the builder machine definition or its number of data disks is invalid"))
	}
	seen := map[string]bool{}
	for _, disk := range q.Data {
		if builderStorageRoles[disk.Key] == "" || seen[disk.Key] || validateDataVolumeRequest(DataVolumeRequest{RequestID: q.RequestID, Key: disk.Key, CapacityBytes: disk.CapacityBytes}) != nil {
			return errors.Join(ErrBuilderStorage, errors.New("data disk "+disk.Key+" is unknown, repeated or has an invalid capacity"))
		}
		seen[disk.Key] = true
	}
	return nil
}

func builderStorageSpec(q BuilderStorageRequest) MachineSpec {
	spec := q.Spec
	spec.Purpose = BaseBuilderPurpose
	return spec
}

func (b BuilderStorage) storage() PersistentStorage {
	if b.Root == nil {
		return PersistentStorage{}
	}
	storage := rootStorage(*b.Root)
	storage.Layout = 2
	for _, d := range b.Data {
		storage.Volumes = append(storage.Volumes, PersistentVolume{ID: d.ID, Role: "data", Key: d.Key, StoreID: d.StoreID, GUID: d.GUID, Bytes: d.CapacityBytes})
	}
	return storage
}

func validateBuilderStorage(b BuilderStorage) error {
	if b.Request.ImagePolicy == "" && b.Image != nil || b.Request.ImagePolicy != "" && (b.Image == nil || b.Image.Policy != b.Request.ImagePolicy || b.Image.Validate(b.Request.Spec.ImageSHA256, b.Machine.Architecture, b.Machine.GuestUser) != nil) {
		return ErrBuilderStorage
	}
	if !importIDPattern.MatchString(b.ID) || !importIDPattern.MatchString(b.Machine.ID) || !importIDPattern.MatchString(b.StoreID) || !importIDPattern.MatchString(b.LayoutID) || validateBuilderStorageRequest(b.Request) != nil || b.Machine.Spec != builderStorageSpec(b.Request) || b.Machine.OwnerUID != b.ActorUID || b.Machine.RequestID != b.ID || b.CreatedAt.IsZero() || b.UpdatedAt.Before(b.CreatedAt) || !artifactDigestPattern.MatchString(b.RecipeSHA256) || b.ErrorCode != "" && b.ErrorCode != "builder-storage-incomplete" || len(b.VolumeIDs) != len(b.Request.Data)+1 || len(b.Filesystems) != len(b.Request.Data) || len(b.Data) > len(b.Request.Data) {
		return ErrBuilderStorage
	}
	seen := map[string]bool{b.ID: true, b.LayoutID: true}
	for _, id := range b.VolumeIDs {
		if !importIDPattern.MatchString(id) || seen[id] {
			return ErrBuilderStorage
		}
		seen[id] = true
	}
	for i, f := range b.Filesystems {
		if !importIDPattern.MatchString(f.UUID) || f.UUID == "00000000000000000000000000000000" || seen[f.UUID] || f.VolumeID != b.VolumeIDs[i+1] || f.Key != b.Request.Data[i].Key || f.Bytes != b.Request.Data[i].CapacityBytes || f.Target != builderStorageRoles[f.Key] {
			return ErrBuilderStorage
		}
		seen[f.UUID] = true
	}
	if b.Root != nil && (b.Root.ID != b.VolumeIDs[0] || b.Root.MachineID != b.Machine.ID || b.Root.ActorUID != b.ActorUID || b.Root.StoreID != b.StoreID || b.Root.Stage != "ready" || b.Root.CapacityBytes != int64(b.Request.Spec.DiskGiB)<<30 || b.Root.GenerationID != "" || b.Root.CloneSource != (VolumeCloneOrigin{})) {
		return ErrBuilderStorage
	}
	for i, d := range b.Data {
		q := b.Request.Data[i]
		if b.Root == nil || validateDataVolume(d) != nil || d.ID != b.VolumeIDs[i+1] || d.MachineID != b.Machine.ID || d.ActorUID != b.ActorUID || d.RequestID != d.ID || d.StoreID != b.StoreID || d.Key != q.Key || d.CapacityBytes != q.CapacityBytes || d.Stage != "ready" || d.CloneSource != (VolumeCloneOrigin{}) {
			return ErrBuilderStorage
		}
	}
	if b.Layout != nil && (validateStorageLayout(*b.Layout) != nil || b.Layout.ID != b.LayoutID || b.Layout.ActorUID != b.ActorUID || b.Layout.RequestID != b.ID || b.Layout.PreviousLayoutID != "" || !reflect.DeepEqual(b.Layout.Storage, b.storage())) {
		return ErrBuilderStorage
	}
	if err := validateBuilderStorageProgress(b); err != nil {
		return err
	}
	return nil
}

const builderStorageColumns = "id,machine_id,store_id,layout_id,actor_uid,request_id,request_sha,stage,record"

func builderRequestSHA(q BuilderStorageRequest) string {
	raw, err := json.Marshal(q)
	if err != nil {
		return ""
	}
	return digest(raw)
}

func (r *Registry) builderStorage(ctx context.Context, id string) (BuilderStorage, error) {
	var b BuilderStorage
	var machine, store, layout, request, requestSHA, stage string
	var actor uint32
	var raw []byte
	if err := r.db.QueryRowContext(ctx, "SELECT "+builderStorageColumns+" FROM builder_storage WHERE id=?", id).Scan(&b.ID, &machine, &store, &layout, &actor, &request, &requestSHA, &stage, &raw); err != nil {
		return b, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validateBuilderStorage(b) != nil || b.ID != id || b.Machine.ID != machine || b.StoreID != store || b.LayoutID != layout || b.ActorUID != actor || b.Request.RequestID != request || builderRequestSHA(b.Request) != requestSHA || b.Stage != stage {
		return BuilderStorage{}, ErrBuilderStorage
	}
	if err := r.checkBuilderStorageRelations(ctx, b); err != nil {
		return BuilderStorage{}, err
	}
	return b, nil
}

func (r *Registry) builderStorageForMachine(ctx context.Context, machine string) (*BuilderStorage, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM builder_storage WHERE machine_id=?", machine).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := r.builderStorage(ctx, id)
	return &b, err
}

func (r *Registry) BuilderStorages(ctx context.Context, actor uint32) ([]BuilderStorage, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM builder_storage WHERE actor_uid=? ORDER BY id", actor)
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
	items := []BuilderStorage{}
	for _, id := range ids {
		b, err := r.builderStorage(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, b)
	}
	return items, nil
}

func (r *Registry) saveBuilderStorage(ctx context.Context, b BuilderStorage) error {
	if validateBuilderStorage(b) != nil {
		return ErrBuilderStorage
	}
	if err := r.destructionBusy(ctx, b.Machine.ID); err != nil {
		return err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE builder_storage SET stage=?,record=? WHERE id=? AND request_sha=?", b.Stage, raw, b.ID, builderRequestSHA(b.Request))
	return diskJournalResult(result, err)
}
