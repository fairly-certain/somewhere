package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

type MachineRetirement struct {
	ID               string    `json:"id" yaml:"id"`
	AccountCleanupID string    `json:"account_cleanup_id" yaml:"account_cleanup_id"`
	ReservationID    string    `json:"reservation_id" yaml:"reservation_id"`
	Machine          Machine   `json:"machine" yaml:"machine"`
	ActorUID         uint32    `json:"actor_uid" yaml:"actor_uid"`
	RequestID        string    `json:"request_id" yaml:"request_id"`
	RetiredAt        time.Time `json:"retired_at" yaml:"retired_at"`
}

const machineRetirementColumns = "id,account_cleanup_id,machine_id,actor_uid,request_id,record"

func validateMachineRetirement(item MachineRetirement) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.AccountCleanupID) || !importIDPattern.MatchString(item.ReservationID) || !importIDPattern.MatchString(item.Machine.ID) || !importIDPattern.MatchString(item.RequestID) || item.RetiredAt.IsZero() {
		return ErrMachineDestruction
	}
	return nil
}
func scanMachineRetirement(row interface{ Scan(...any) error }) (MachineRetirement, error) {
	var item MachineRetirement
	var id, account, machine, request string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &account, &machine, &actor, &request, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateMachineRetirement(item) != nil || item.ID != id || item.AccountCleanupID != account || item.Machine.ID != machine || item.ActorUID != actor || item.RequestID != request {
		return item, ErrMachineDestruction
	}
	return item, nil
}
func (r *Registry) machineRetired(ctx context.Context, id string) (bool, error) {
	_, err := scanMachineRetirement(r.db.QueryRowContext(ctx, "SELECT "+machineRetirementColumns+" FROM machine_retirements WHERE machine_id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}
func (r *Registry) MachineRetirements(ctx context.Context) ([]MachineRetirement, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+machineRetirementColumns+" FROM machine_retirements ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineRetirement{}
	for rows.Next() {
		item, err := scanMachineRetirement(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}
func (r *Registry) RetireMachine(ctx context.Context, accountID, request string, actor uint32) (MachineRetirement, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.retireMachineLocked(ctx, accountID, request, actor, false)
}

// Caller holds destructionMu; resource-specific locks remain owned here.
// When priorVerified is true, the caller just verified launch files, TAP,
// storage, and account absence in earlier stages without releasing destructionMu.
func (r *Registry) retireMachineLocked(ctx context.Context, accountID, request string, actor uint32, priorVerified bool) (MachineRetirement, error) {
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, accountCleanupTimeout)
	defer cancel()
	item, err := scanMachineRetirement(r.db.QueryRowContext(ctx, "SELECT "+machineRetirementColumns+" FROM machine_retirements WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.AccountCleanupID != accountID {
			return item, ErrMachineDestruction
		}
		return item, nil
	}
	if !errors.Is(err, sql.ErrNoRows) || !importIDPattern.MatchString(request) {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	account, err := scanAccountCleanup(r.db.QueryRowContext(ctx, "SELECT "+accountCleanupColumns+" FROM machine_account_cleanups WHERE id=?", accountID))
	if err != nil || account.Stage != "ready" || account.ErrorCode != "" {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	storage, network, files, held, attempts, err := r.accountCleanupParent(ctx, account.StorageCleanupID)
	if err != nil || held.Machine.ID != account.MachineID {
		return item, errors.Join(ErrMachineDestruction, err)
	}
	if priorVerified {
		if err := r.storageCleanupRetention(ctx, storage.Plan); err != nil {
			return item, err
		}
	} else {
		if err := r.requireErasedMachineResources(ctx, storage, network, files, attempts); err != nil {
			return item, err
		}
		if err := r.identities.InspectAccountCleanupAbsent(ctx, accountCleanupIdentity(account)); err != nil {
			return item, err
		}
	}
	id, err := newResourceID()
	if err != nil {
		return item, err
	}
	item = MachineRetirement{ID: id, AccountCleanupID: accountID, ReservationID: held.ID, Machine: held.Machine, ActorUID: actor, RequestID: request, RetiredAt: time.Now().UTC()}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, err
	}
	defer func() { _ = tx.Rollback() }()
	if account.Evidence != nil && account.Evidence.UID != 0 {
		result, err := tx.ExecContext(ctx, "UPDATE host_identity_allocations SET state='released' WHERE machine_id=? AND uid=? AND gid=? AND state='held'", account.MachineID, account.Evidence.UID, account.Evidence.GID)
		if err := diskJournalResult(result, err); err != nil {
			return item, err
		}
	}
	if account.Evidence == nil || account.Evidence.UID == 0 {
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM host_identity_allocations WHERE machine_id=? AND state='held'", account.MachineID).Scan(&count); err != nil || count != 0 {
			return item, errors.Join(ErrMachineDestruction, err)
		}
	}
	result, err := tx.ExecContext(ctx, "DELETE FROM machine_names WHERE name=? AND machine_id=?", held.Machine.Spec.Name, held.Machine.ID)
	if err := diskJournalResult(result, err); err != nil {
		return item, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_retirements(id,account_cleanup_id,machine_id,actor_uid,request_id,record) VALUES(?,?,?,?,?,?)", item.ID, accountID, held.Machine.ID, actor, request, raw); err != nil {
		return item, err
	}
	return item, tx.Commit()
}
