package machined

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

const legacyStoragePool = "forge"
const defaultStoragePool = "somewhere"

// A storage record written before pool names were recorded always used forge.
type zfsPoolName string

func (p zfsPoolName) name() string {
	if p == "" {
		return legacyStoragePool
	}
	return string(p)
}

func (p zfsPoolName) valid() bool {
	return p == "" || p == legacyStoragePool || p == defaultStoragePool
}

const storageSetupTimeout = 2 * time.Minute

var (
	ErrStorageRequest     = errors.New("invalid storage setup request")
	ErrStorageConflict    = errors.New("storage setup differs from the recorded intent")
	ErrStorageUnavailable = errors.New("owned storage is unavailable")
	errPoolNotImported    = errors.New("owned pool is not imported")
)

type StorageRequest struct {
	CapacityGiB   uint32 `json:"capacity_gib" yaml:"capacity_gib"`
	StateQuotaGiB uint32 `json:"state_quota_gib" yaml:"state_quota_gib"`
}

type BackingIdentity struct {
	Device uint64 `json:"device" yaml:"device"`
	Inode  uint64 `json:"inode" yaml:"inode"`
	Bytes  uint64 `json:"bytes" yaml:"bytes"`
}

// StoragePool is a durable setup journal. Stage records completed setup work,
// not a current health observation. Its identity never comes from a client.
type StoragePool struct {
	PoolName  zfsPoolName       `json:"pool_name,omitempty" yaml:"pool_name,omitempty"`
	ID        string            `json:"id" yaml:"id"`
	Request   StorageRequest    `json:"request" yaml:"request"`
	Stage     string            `json:"stage" yaml:"stage"`
	Backing   BackingIdentity   `json:"backing" yaml:"backing"`
	GUID      string            `json:"guid,omitempty" yaml:"guid,omitempty"`
	Datasets  map[string]string `json:"datasets,omitempty" yaml:"datasets,omitempty"`
	ActorUID  uint32            `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt time.Time         `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time         `json:"updated_at" yaml:"updated_at"`
	ErrorCode string            `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// ZFSName returns the native name this storage record owns.
func (p StoragePool) ZFSName() string {
	return p.PoolName.name()
}

type PoolObservation struct {
	GUID             string `json:"guid" yaml:"guid"`
	SizeBytes        uint64 `json:"size_bytes" yaml:"size_bytes"`
	AllocatedBytes   uint64 `json:"allocated_bytes" yaml:"allocated_bytes"`
	FreeBytes        uint64 `json:"free_bytes" yaml:"free_bytes"`
	Health           string `json:"health" yaml:"health"`
	AutoTrim         string `json:"autotrim,omitempty" yaml:"autotrim,omitempty"`
	BackingDiskBytes uint64 `json:"backing_disk_bytes,omitempty" yaml:"backing_disk_bytes,omitempty"`
	ReclaimableBytes uint64 `json:"reclaimable_bytes,omitempty" yaml:"reclaimable_bytes,omitempty"`
}

type StoragePlan struct {
	Request            StorageRequest `json:"request" yaml:"request"`
	Pool               string         `json:"pool" yaml:"pool"`
	Directory          string         `json:"directory" yaml:"directory"`
	StateDirectory     string         `json:"state_directory" yaml:"state_directory"`
	HostAvailableBytes uint64         `json:"host_available_bytes" yaml:"host_available_bytes"`
	HostReserveBytes   uint64         `json:"host_reserve_bytes" yaml:"host_reserve_bytes"`
	Configured         bool           `json:"configured" yaml:"configured"`
}

type StorageStatus struct {
	Store       *StoragePool     `json:"store,omitempty" yaml:"store,omitempty"`
	Observation *PoolObservation `json:"observation,omitempty" yaml:"observation,omitempty"`
	ErrorCode   string           `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

// storageHost owns the native ZFS and filesystem boundary. The registry owns
// intent, progress and retry decisions. Native observations never write SQL.
type storageHost interface {
	Plan(context.Context, StorageRequest) (StoragePlan, error)
	Backing(context.Context, StoragePool) (BackingIdentity, error)
	EnsurePool(context.Context, StoragePool) (PoolObservation, error)
	EnsureDatasets(context.Context, StoragePool) (map[string]string, error)
	Observe(context.Context, StoragePool) (PoolObservation, error)
}

func validateStorageRequest(request StorageRequest) error {
	if request.CapacityGiB < 16 || request.CapacityGiB > 65536 || request.StateQuotaGiB == 0 || request.StateQuotaGiB > request.CapacityGiB-8 {
		return fmt.Errorf("%w: choose 16–65536 GiB capacity and a positive saved-state quota leaving at least 8 GiB for disks", ErrStorageRequest)
	}
	return nil
}

func (r *Registry) StoragePlan(ctx context.Context, request StorageRequest) (StoragePlan, error) {
	if err := validateStorageRequest(request); err != nil {
		return StoragePlan{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil {
		return StoragePlan{}, err
	}
	if store != nil && store.Request != request {
		return StoragePlan{}, ErrStorageConflict
	}
	plan, err := r.storage.Plan(ctx, request)
	plan.Configured = store != nil
	return plan, err
}

func (r *Registry) StorageStatus(ctx context.Context) (StorageStatus, error) {
	store, err := r.storageRecord(ctx)
	if err != nil {
		return StorageStatus{}, err
	}
	status := StorageStatus{Store: store}
	if store == nil {
		return status, nil
	}
	if store.GUID == "" {
		status.ErrorCode = store.ErrorCode
		return status, nil
	}
	observation, err := r.storage.Observe(ctx, *store)
	if err != nil {
		status.ErrorCode = "pool-observation-failed"
		if errors.Is(err, errPoolNotImported) {
			status.ErrorCode = "pool-not-imported"
		}
		return status, nil
	}
	status.Observation = &observation
	return status, nil
}

func (r *Registry) InitialiseStorage(ctx context.Context, request StorageRequest, actor uint32) (StoragePool, error) {
	if err := validateStorageRequest(request); err != nil {
		return StoragePool{}, err
	}
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, storageSetupTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return StoragePool{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil {
		return StoragePool{}, err
	}
	if store != nil && store.Request != request {
		return StoragePool{}, ErrStorageConflict
	}
	if store == nil {
		plan, err := r.storage.Plan(ctx, request)
		if err != nil {
			return StoragePool{}, err
		}
		capacity := uint64(request.CapacityGiB) << 30
		if plan.HostAvailableBytes < capacity || plan.HostAvailableBytes-capacity < plan.HostReserveBytes {
			return StoragePool{}, fmt.Errorf("%w: backing capacity plus host reserve exceeds available space", ErrStorageUnavailable)
		}
		id := make([]byte, 16)
		if _, err := rand.Read(id); err != nil {
			return StoragePool{}, err
		}
		now := time.Now().UTC()
		pool := zfsPoolName(plan.Pool)
		if pool != defaultStoragePool && pool != legacyStoragePool {
			return StoragePool{}, errors.New("invalid planned storage pool name")
		}
		if pool == legacyStoragePool {
			pool = ""
		}
		store = &StoragePool{PoolName: pool, ID: hex.EncodeToString(id), Request: request, Stage: "planned", ActorUID: actor, CreatedAt: now, UpdatedAt: now}
		payload, err := json.Marshal(store)
		if err != nil {
			return StoragePool{}, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO storage_pool(singleton,store_id,record) VALUES(1,?,?)", store.ID, payload); err != nil {
			return StoragePool{}, err
		}
	}
	return r.resumeStorage(ctx, *store)
}

// RecoverStorage runs only from the service owner, before admitting requests.
// A native setup error remains inspectable. A journal write error stops recovery.
func (r *Registry) RecoverStorage(ctx context.Context) error {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, storageSetupTimeout)
	defer cancel()
	_, err = r.resumeStorage(ctx, *store)
	if err == nil {
		return nil
	}
	var journal *storageJournalError
	if errors.As(err, &journal) {
		return err
	}
	return nil
}

type storageJournalError struct{ err error }

func (e *storageJournalError) Error() string { return "storage journal: " + e.err.Error() }
func (e *storageJournalError) Unwrap() error { return e.err }

func (r *Registry) resumeStorage(ctx context.Context, store StoragePool) (StoragePool, error) {
	fail := func(cause error) (StoragePool, error) {
		var journal *storageJournalError
		if errors.As(cause, &journal) {
			return store, cause
		}
		store.ErrorCode = "storage-setup-failed"
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := r.saveStorage(cleanup, &store); err != nil {
			return store, err
		}
		return store, fmt.Errorf("%w: %w", ErrStorageUnavailable, cause)
	}
	if store.Stage == "planned" {
		backing, err := r.storage.Backing(ctx, store)
		if err != nil {
			return fail(err)
		}
		if backing.Inode == 0 || backing.Bytes != uint64(store.Request.CapacityGiB)<<30 {
			return fail(errors.New("invalid observed backing identity"))
		}
		store.Backing, store.Stage, store.ErrorCode = backing, "backing-ready", ""
		if err := r.saveStorage(ctx, &store); err != nil {
			return fail(err)
		}
	}
	observation, err := r.storage.EnsurePool(ctx, store)
	if err != nil {
		return fail(err)
	}
	if guid, err := zfsNumber(observation.GUID); err != nil || guid == 0 {
		return fail(errors.New("invalid observed pool identity"))
	}
	if store.GUID != "" && store.GUID != observation.GUID {
		return fail(errors.New("storage pool GUID changed"))
	}
	if store.Stage == "backing-ready" {
		store.GUID, store.Stage, store.ErrorCode = observation.GUID, "pool-ready", ""
		if err := r.saveStorage(ctx, &store); err != nil {
			return fail(err)
		}
	}
	datasets, err := r.storage.EnsureDatasets(ctx, store)
	if err != nil {
		return fail(err)
	}
	if err := validateStorageDatasets(datasets); err != nil {
		return fail(err)
	}
	for role, expected := range store.Datasets {
		if datasets[role] != expected {
			return fail(errors.New("owned dataset GUID changed"))
		}
	}
	store.Datasets = datasets
	store.Stage, store.ErrorCode = "ready", ""
	if err := r.saveStorage(ctx, &store); err != nil {
		return fail(err)
	}
	return store, nil
}

func (r *Registry) storageRecord(ctx context.Context) (*StoragePool, error) {
	var payload []byte
	if err := r.db.QueryRowContext(ctx, "SELECT record FROM storage_pool WHERE singleton=1").Scan(&payload); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	var store StoragePool
	if err := json.Unmarshal(payload, &store); err != nil {
		return nil, err
	}
	if !store.PoolName.valid() || !importIDPattern.MatchString(store.ID) || validateStorageRequest(store.Request) != nil {
		return nil, errors.New("invalid stored storage identity")
	}
	switch store.Stage {
	case "planned", "backing-ready", "pool-ready", "ready":
	default:
		return nil, errors.New("invalid stored storage stage")
	}
	if store.Stage != "planned" && (store.Backing.Inode == 0 || store.Backing.Bytes != uint64(store.Request.CapacityGiB)<<30) {
		return nil, errors.New("invalid stored backing identity")
	}
	if store.Stage == "pool-ready" || store.Stage == "ready" {
		guid, err := zfsNumber(store.GUID)
		if err != nil || guid == 0 {
			return nil, errors.New("invalid stored pool identity")
		}
	}
	if store.Stage == "ready" {
		if err := validateStorageDatasets(store.Datasets); err != nil {
			return nil, err
		}
	}
	return &store, nil
}

func validateStorageDatasets(datasets map[string]string) error {
	if len(datasets) != 3 {
		return errors.New("incomplete owned dataset identities")
	}
	for _, role := range []string{"images", "machines", "states"} {
		guid, err := zfsNumber(datasets[role])
		if err != nil || guid == 0 {
			return errors.New("invalid owned dataset identity")
		}
	}
	return nil
}

func (r *Registry) saveStorage(ctx context.Context, store *StoragePool) error {
	store.UpdatedAt = time.Now().UTC()
	payload, err := json.Marshal(store)
	if err != nil {
		return &storageJournalError{err}
	}
	result, err := r.db.ExecContext(ctx, "UPDATE storage_pool SET record=? WHERE singleton=1 AND store_id=?", payload, store.ID)
	if err != nil {
		return &storageJournalError{err}
	}
	count, err := result.RowsAffected()
	if err != nil {
		return &storageJournalError{err}
	}
	if count != 1 {
		return &storageJournalError{errors.New("storage intent disappeared")}
	}
	return nil
}
