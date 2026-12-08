package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

type MachineAccountCleanup struct {
	ID               string                  `json:"id" yaml:"id"`
	StorageCleanupID string                  `json:"storage_cleanup_id" yaml:"storage_cleanup_id"`
	MachineID        string                  `json:"machine_id" yaml:"machine_id"`
	ActorUID         uint32                  `json:"actor_uid" yaml:"actor_uid"`
	RequestID        string                  `json:"request_id" yaml:"request_id"`
	Stage            string                  `json:"stage" yaml:"stage"`
	Identity         HostIdentity            `json:"identity" yaml:"identity"`
	Reserved         bool                    `json:"reserved" yaml:"reserved"`
	Evidence         *AccountCleanupEvidence `json:"evidence,omitempty" yaml:"evidence,omitempty"`
	ErrorCode        string                  `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt        time.Time               `json:"created_at" yaml:"created_at"`
	UpdatedAt        time.Time               `json:"updated_at" yaml:"updated_at"`
}

const accountCleanupColumns = "id,storage_cleanup_id,machine_id,actor_uid,request_id,stage,record"
const accountCleanupTimeout = 15 * time.Minute

func validateAccountCleanup(item MachineAccountCleanup) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.StorageCleanupID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "reviewing" && item.Stage != "removing" && item.Stage != "ready" || !validIdentityName(item.Identity) || item.Identity.MachineID != item.MachineID || item.ErrorCode != "" && item.ErrorCode != "machine-account-cleanup-incomplete" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
		return ErrMachineDestruction
	}
	if item.Stage == "reviewing" && item.Evidence != nil || item.Stage != "reviewing" && item.Evidence == nil {
		return ErrMachineDestruction
	}
	if item.Evidence != nil {
		e := *item.Evidence
		if validateAccountCleanupEvidence(e) != nil || e.MachineID != item.MachineID || e.Name != item.Identity.Name || item.Identity.UID != 0 && (e.UID != item.Identity.UID || e.GID != item.Identity.GID) || !item.Reserved && (e.UID != 0 || e.GID != 0) {
			return ErrMachineDestruction
		}
	}
	return nil
}
func scanAccountCleanup(row interface{ Scan(...any) error }) (MachineAccountCleanup, error) {
	var item MachineAccountCleanup
	var id, storage, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &storage, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateAccountCleanup(item) != nil || item.ID != id || item.StorageCleanupID != storage || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}
func (r *Registry) AccountCleanups(ctx context.Context) ([]MachineAccountCleanup, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+accountCleanupColumns+" FROM machine_account_cleanups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineAccountCleanup{}
	for rows.Next() {
		item, err := scanAccountCleanup(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) saveAccountCleanup(ctx context.Context, item MachineAccountCleanup) error {
	if err := validateAccountCleanup(item); err != nil {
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
	if item.Evidence != nil && item.Evidence.UID != 0 {
		e := item.Evidence
		if _, err := tx.ExecContext(ctx, "INSERT INTO host_identity_allocations(machine_id,uid,gid,state) VALUES(?,?,?,'held') ON CONFLICT(machine_id) DO NOTHING", item.MachineID, e.UID, e.GID); err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM host_identity_allocations WHERE machine_id=? AND uid=? AND gid=? AND state='held'", item.MachineID, e.UID, e.GID).Scan(&count); err != nil || count != 1 {
			return errors.Join(ErrMachineDestruction, err)
		}
	}
	result, err := tx.ExecContext(ctx, "UPDATE machine_account_cleanups SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

func (r *Registry) accountCleanupParent(ctx context.Context, storageID string) (MachineStorageCleanup, MachineNetworkCleanup, MachineFileCleanup, MachineDestructionReservation, []LaunchAttempt, error) {
	var network MachineNetworkCleanup
	var files MachineFileCleanup
	var held MachineDestructionReservation
	storage, err := scanStorageCleanup(r.db.QueryRowContext(ctx, "SELECT "+storageCleanupColumns+" FROM machine_storage_cleanups WHERE id=?", storageID))
	if err != nil || storage.Stage != "ready" || storage.ErrorCode != "" {
		return storage, network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	network, files, held, attempts, err := r.storageCleanupParent(ctx, storage.NetworkCleanupID)
	if err != nil || held.Machine.ID != storage.MachineID || held.Machine != storage.Plan.Machine || !reflect.DeepEqual(held.Root, storage.Plan.Root) || !reflect.DeepEqual(held.DataVolumes, storage.Plan.DataVolumes) {
		return storage, network, files, held, nil, errors.Join(ErrMachineDestruction, err)
	}
	return storage, network, files, held, attempts, nil
}
func (r *Registry) requireErasedMachineResources(ctx context.Context, storage MachineStorageCleanup, network MachineNetworkCleanup, files MachineFileCleanup, attempts []LaunchAttempt) error {
	if err := r.removeLaunchFilesAll(ctx, attempts, files.Launches); err != nil {
		return err
	}
	if network.Lease != nil {
		if err := r.network.InspectTapAbsent(ctx, *network.Lease); err != nil {
			return err
		}
	}
	if err := r.storageCleanupRetention(ctx, storage.Plan); err != nil {
		return err
	}
	return r.diskHost.InspectStorageCleanupAbsent(ctx, storage.Plan)
}
func (r *Registry) reserveAccountCleanup(ctx context.Context, storageID, request string, actor uint32, held MachineDestructionReservation) (MachineAccountCleanup, error) {
	var item MachineAccountCleanup
	if !importIDPattern.MatchString(request) {
		return item, ErrMachineDestruction
	}
	item, err := scanAccountCleanup(r.db.QueryRowContext(ctx, "SELECT "+accountCleanupColumns+" FROM machine_account_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.StorageCleanupID != storageID || item.MachineID != held.Machine.ID || item.Reserved != (held.Identity != nil) || held.Identity != nil && !reflect.DeepEqual(item.Identity, *held.Identity) {
			return item, ErrMachineDestruction
		}
		return item, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, err
	}
	current, err := r.hostIdentity(ctx, held.Machine.ID)
	if err != nil || !reflect.DeepEqual(current, held.Identity) {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	identity := HostIdentity{MachineID: held.Machine.ID, Name: "forge-vm-" + held.Machine.ID[:16], Stage: "planned"}
	if held.Identity != nil {
		identity = *held.Identity
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	now := time.Now().UTC()
	item = MachineAccountCleanup{ID: id, StorageCleanupID: storageID, MachineID: held.Machine.ID, ActorUID: actor, RequestID: request, Stage: "reviewing", Identity: identity, Reserved: held.Identity != nil, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO machine_account_cleanups(id,storage_cleanup_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", item.ID, storageID, item.MachineID, actor, request, item.Stage, raw)
	return item, err
}
func accountCleanupIdentity(item MachineAccountCleanup) HostIdentity {
	identity := item.Identity
	if item.Evidence != nil {
		identity.UID, identity.GID = item.Evidence.UID, item.Evidence.GID
	}
	return identity
}

type reviewedAccountRemover interface {
	RemoveReviewedAccountCleanup(ctx context.Context, identity HostIdentity, reviewed AccountCleanupEvidence) error
}

func (r *Registry) CleanupMachineAccount(ctx context.Context, storageID, request string, actor uint32) (MachineAccountCleanup, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.cleanupMachineAccountLocked(ctx, storageID, request, actor, false)
}

// Caller holds destructionMu; resource-specific locks remain owned here.
// When priorVerified is true, the caller just verified launch files, TAP, and
// storage absence in earlier stages without releasing destructionMu.
func (r *Registry) cleanupMachineAccountLocked(ctx context.Context, storageID, request string, actor uint32, priorVerified bool) (MachineAccountCleanup, error) {
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, accountCleanupTimeout)
	defer cancel()
	// A terminal receipt makes this a historical replay. Its numeric IDs may
	// now belong to another machine; never recheck or mutate that new owner.
	cached, err := scanAccountCleanup(r.db.QueryRowContext(ctx, "SELECT "+accountCleanupColumns+" FROM machine_account_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if cached.StorageCleanupID != storageID {
			return cached, ErrMachineDestruction
		}
		retired, err := r.machineRetired(ctx, cached.MachineID)
		if err != nil {
			return cached, err
		}
		if retired {
			if cached.Stage != "ready" || cached.ErrorCode != "" {
				return cached, ErrMachineDestruction
			}
			return cached, nil
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return cached, err
	}
	storage, network, files, held, attempts, err := r.accountCleanupParent(ctx, storageID)
	if err != nil {
		return MachineAccountCleanup{}, err
	}
	item, err := r.reserveAccountCleanup(ctx, storageID, request, actor, held)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (MachineAccountCleanup, error) {
		item.ErrorCode, item.UpdatedAt = "machine-account-cleanup-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrMachineDestruction, cause, r.saveAccountCleanup(cleanup, item))
	}
	if priorVerified {
		if err := r.storageCleanupRetention(ctx, storage.Plan); err != nil {
			return fail(err)
		}
	} else if err := r.requireErasedMachineResources(ctx, storage, network, files, attempts); err != nil {
		return fail(err)
	}
	justReviewed := false
	if item.Stage == "reviewing" {
		evidence, err := r.identities.ReviewAccountCleanup(ctx, item.Identity)
		if err != nil {
			return fail(err)
		}
		item.Evidence, item.Stage, item.ErrorCode, item.UpdatedAt = &evidence, "removing", "", time.Now().UTC()
		if err := r.saveAccountCleanup(ctx, item); err != nil {
			return item, err
		}
		justReviewed = true
	}
	if item.Stage == "ready" {
		if err := r.identities.InspectAccountCleanupAbsent(ctx, accountCleanupIdentity(item)); err != nil {
			return fail(err)
		}
	} else if justReviewed {
		if fast, ok := r.identities.(reviewedAccountRemover); ok {
			if err := fast.RemoveReviewedAccountCleanup(ctx, accountCleanupIdentity(item), *item.Evidence); err != nil {
				return fail(err)
			}
		} else if err := r.identities.RemoveAccountCleanup(ctx, accountCleanupIdentity(item), *item.Evidence); err != nil {
			return fail(err)
		}
	} else if err := r.identities.RemoveAccountCleanup(ctx, accountCleanupIdentity(item), *item.Evidence); err != nil {
		return fail(err)
	}
	if item.Stage != "ready" || item.ErrorCode != "" {
		item.Stage, item.ErrorCode, item.UpdatedAt = "ready", "", time.Now().UTC()
		if err := r.saveAccountCleanup(ctx, item); err != nil {
			return fail(err)
		}
	}
	return item, nil
}
