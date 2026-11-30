package machined

import (
	"context"
	"encoding/json"
	"errors"
)

// Published identities are immutable history. Numeric IDs belong to current
// allocations and remain held until native cleanup and terminal retirement.
type identityAllocations struct {
	UIDs []uint32
	GIDs []uint32
}

func (r *Registry) heldIdentityAllocations(ctx context.Context) (identityAllocations, error) {
	result := identityAllocations{UIDs: []uint32{}, GIDs: []uint32{}}
	rows, err := r.db.QueryContext(ctx, "SELECT uid,gid FROM host_identity_allocations WHERE state='held' ORDER BY machine_id")
	if err != nil {
		return result, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var uid, gid uint32
		if err := rows.Scan(&uid, &gid); err != nil {
			return result, err
		}
		result.UIDs = append(result.UIDs, uid)
		result.GIDs = append(result.GIDs, gid)
	}
	return result, rows.Err()
}

func (r *Registry) bindHostIdentity(ctx context.Context, identity HostIdentity, uid, gid uint32) (HostIdentity, error) {
	if uid == 0 || gid == 0 || uid == 0xffffffff || gid == 0xffffffff || identity.Stage != "planned" || identity.UID != 0 || identity.GID != 0 {
		return identity, ErrHostIdentity
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return identity, err
	}
	defer func() { _ = tx.Rollback() }()
	identity.UID, identity.GID = uid, gid
	data, err := json.Marshal(identity)
	if err != nil {
		return identity, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO host_identity_allocations(machine_id,uid,gid,state) VALUES(?,?,?,'held')", identity.MachineID, uid, gid); err != nil {
		return identity, errors.Join(ErrHostIdentity, err)
	}
	result, err := tx.ExecContext(ctx, "UPDATE host_identities SET record=? WHERE machine_id=? AND uid IS NULL AND gid IS NULL", data, identity.MachineID)
	if err := diskJournalResult(result, err); err != nil {
		return identity, err
	}
	return identity, tx.Commit()
}
func (r *Registry) requireHeldHostIdentity(ctx context.Context, identity HostIdentity) error {
	var count int
	err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM host_identity_allocations WHERE machine_id=? AND uid=? AND gid=? AND state='held'", identity.MachineID, identity.UID, identity.GID).Scan(&count)
	if err != nil || count != 1 {
		return errors.Join(ErrHostIdentity, err)
	}
	return nil
}
