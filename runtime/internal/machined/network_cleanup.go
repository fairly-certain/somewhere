package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

// MachineNetworkCleanup retains the original lease even after its allocation
// is released. This history never becomes deletion authority for a replacement.
type MachineNetworkCleanup struct {
	ID            string        `json:"id" yaml:"id"`
	FileCleanupID string        `json:"file_cleanup_id" yaml:"file_cleanup_id"`
	MachineID     string        `json:"machine_id" yaml:"machine_id"`
	ActorUID      uint32        `json:"actor_uid" yaml:"actor_uid"`
	RequestID     string        `json:"request_id" yaml:"request_id"`
	Stage         string        `json:"stage" yaml:"stage"`
	Lease         *NetworkLease `json:"lease,omitempty" yaml:"lease,omitempty"`
	ErrorCode     string        `json:"error_code,omitempty" yaml:"error_code,omitempty"`
	CreatedAt     time.Time     `json:"created_at" yaml:"created_at"`
	UpdatedAt     time.Time     `json:"updated_at" yaml:"updated_at"`
}

const networkCleanupTimeout = fileCleanupTimeout
const networkCleanupColumns = "id,file_cleanup_id,machine_id,actor_uid,request_id,stage,record"

func validateNetworkCleanup(item MachineNetworkCleanup) error {
	if !importIDPattern.MatchString(item.ID) || !importIDPattern.MatchString(item.FileCleanupID) || !importIDPattern.MatchString(item.MachineID) || !importIDPattern.MatchString(item.RequestID) || item.Stage != "removing" && item.Stage != "ready" || item.ErrorCode != "" && item.ErrorCode != "machine-network-cleanup-incomplete" || item.CreatedAt.IsZero() || item.UpdatedAt.Before(item.CreatedAt) {
		return ErrMachineDestruction
	}
	if item.Lease != nil && (item.Lease.MachineID != item.MachineID || !importIDPattern.MatchString(item.Lease.ID) || !importIDPattern.MatchString(item.Lease.NetworkID)) {
		return ErrMachineDestruction
	}
	return nil
}

func scanNetworkCleanup(row interface{ Scan(...any) error }) (MachineNetworkCleanup, error) {
	var item MachineNetworkCleanup
	var id, files, machine, request, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &files, &machine, &actor, &request, &stage, &raw); err != nil {
		return item, err
	}
	if json.Unmarshal(raw, &item) != nil || validateNetworkCleanup(item) != nil || item.ID != id || item.FileCleanupID != files || item.MachineID != machine || item.ActorUID != actor || item.RequestID != request || item.Stage != stage {
		return item, ErrMachineDestruction
	}
	return item, nil
}

func (r *Registry) NetworkCleanups(ctx context.Context) ([]MachineNetworkCleanup, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT "+networkCleanupColumns+" FROM machine_network_cleanups ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	items := []MachineNetworkCleanup{}
	for rows.Next() {
		item, err := scanNetworkCleanup(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (r *Registry) reserveNetworkCleanup(ctx context.Context, filesID, request string, actor uint32) (MachineNetworkCleanup, MachineFileCleanup, []LaunchAttempt, error) {
	var item MachineNetworkCleanup
	files, err := scanFileCleanup(r.db.QueryRowContext(ctx, "SELECT "+fileCleanupColumns+" FROM machine_file_cleanups WHERE id=?", filesID))
	if err != nil || files.Stage != "ready" || files.ErrorCode != "" || !importIDPattern.MatchString(request) {
		return item, files, nil, errors.Join(ErrMachineDestruction, err)
	}
	processes, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE id=?", files.RetirementID))
	if err != nil || processes.Stage != "inactive" || processes.ErrorCode != "" || processes.MachineID != files.MachineID {
		return item, files, nil, errors.Join(ErrMachineDestruction, err)
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", processes.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine.ID != files.MachineID {
		return item, files, nil, errors.Join(ErrMachineDestruction, err)
	}
	if err := r.cancelledDestructionStage(ctx, held, request, actor); err != nil {
		return item, files, nil, err
	}

	attempts, err := r.retirementAttempts(ctx, held)
	if err != nil {
		return item, files, nil, err
	}
	item, err = scanNetworkCleanup(r.db.QueryRowContext(ctx, "SELECT "+networkCleanupColumns+" FROM machine_network_cleanups WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		if item.FileCleanupID != filesID || item.MachineID != files.MachineID || !reflect.DeepEqual(item.Lease, held.Lease) {
			return item, files, nil, ErrMachineDestruction
		}
		return item, files, attempts, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return item, files, nil, err
	}
	id, err := newResourceID()
	if err != nil {
		return item, files, nil, err
	}
	now := time.Now().UTC()
	item = MachineNetworkCleanup{ID: id, FileCleanupID: filesID, MachineID: files.MachineID, ActorUID: actor, RequestID: request, Stage: "removing", Lease: held.Lease, CreatedAt: now, UpdatedAt: now}
	raw, err := json.Marshal(item)
	if err != nil {
		return item, files, nil, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return item, files, nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if item.Lease != nil {
		result, err := tx.ExecContext(ctx, "UPDATE network_lease_allocations SET state='retiring' WHERE lease_id=? AND machine_id=? AND address=? AND state='active'", item.Lease.ID, item.MachineID, item.Lease.Address)
		if err := diskJournalResult(result, err); err != nil {
			return item, files, nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO machine_network_cleanups(id,file_cleanup_id,machine_id,actor_uid,request_id,stage,record) VALUES(?,?,?,?,?,?,?)", item.ID, filesID, item.MachineID, actor, request, item.Stage, raw); err != nil {
		return item, files, nil, err
	}
	return item, files, attempts, tx.Commit()
}

func (r *Registry) saveNetworkCleanup(ctx context.Context, item MachineNetworkCleanup) error {
	if err := validateNetworkCleanup(item); err != nil {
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
	if item.Lease != nil {
		state := "retiring"
		if item.Stage == "ready" {
			state = "released"
		}
		result, err := tx.ExecContext(ctx, "UPDATE network_lease_allocations SET state=? WHERE lease_id=? AND machine_id=? AND address=? AND state IN ('retiring','released')", state, item.Lease.ID, item.MachineID, item.Lease.Address)
		if err := diskJournalResult(result, err); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, "UPDATE machine_network_cleanups SET stage=?,record=? WHERE id=?", item.Stage, raw, item.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	return tx.Commit()
}

// CleanupMachineNetwork removes desired policy before the exact inactive TAP.
// The final acknowledgement and address release are one transaction. Ordinary
// reconciliation excludes retiring allocations even after a service restart.
func (r *Registry) CleanupMachineNetwork(ctx context.Context, filesID, request string, actor uint32) (MachineNetworkCleanup, error) {
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	return r.cleanupMachineNetworkLocked(ctx, filesID, request, actor)
}

// Caller holds destructionMu; resource-specific locks remain owned here.
func (r *Registry) cleanupMachineNetworkLocked(ctx context.Context, filesID, request string, actor uint32) (MachineNetworkCleanup, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, networkCleanupTimeout)
	defer cancel()
	item, files, attempts, err := r.reserveNetworkCleanup(ctx, filesID, request, actor)
	if err != nil {
		return item, err
	}
	fail := func(cause error) (MachineNetworkCleanup, error) {
		item.ErrorCode, item.UpdatedAt = "machine-network-cleanup-incomplete", time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrMachineDestruction, cause, r.saveNetworkCleanup(cleanup, item))
	}
	// Recheck current process and file absence, rather than trusting an earlier
	// acknowledgement. No launch mutex is held over native checks.
	if len(files.Launches) != len(attempts) {
		return fail(ErrMachineDestruction)
	}
	for i, set := range files.Launches {
		if err := r.launcher.RemoveFiles(ctx, attempts[i], set); err != nil {
			return fail(err)
		}
	}
	if item.Lease != nil {
		if item.Stage == "ready" {
			if err := r.network.InspectTapAbsent(ctx, *item.Lease); err != nil {
				return fail(err)
			}
		} else {
			inventory, err := r.NetworkInventory(ctx)
			if err != nil {
				return fail(err)
			}
			if inventory.Topology == nil || inventory.Topology.ID != item.Lease.NetworkID {
				return fail(ErrNetworkConflict)
			}
			// Existing shared services are reconciled only; retirement never implicitly
			// enables a service that the host administrator had not installed.
			if _, err := r.finishNetworkLease(ctx, *item.Lease, actor); err != nil {
				return fail(err)
			}
			if err := r.network.RemoveTap(ctx, *inventory.Topology, *item.Lease); err != nil {
				return fail(err)
			}
		}
	}
	if item.Stage != "ready" || item.ErrorCode != "" {
		item.Stage, item.ErrorCode, item.UpdatedAt = "ready", "", time.Now().UTC()
		if err := r.saveNetworkCleanup(ctx, item); err != nil {
			return fail(err)
		}
	}
	return item, nil
}
