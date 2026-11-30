package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

var ErrHostIdentity = errors.New("host identity is unavailable or has changed")

// HostIdentity reserves an account for one machine's jailed VMM. It is distinct
// from both the authorised caller and the guest's account. Ready means reserved,
// not that a process exists or that a guest has booted.
type HostIdentity struct {
	MachineID string    `json:"machine_id" yaml:"machine_id"`
	Name      string    `json:"name" yaml:"name"`
	UID       uint32    `json:"uid" yaml:"uid"`
	GID       uint32    `json:"gid" yaml:"gid"`
	Stage     string    `json:"stage" yaml:"stage"`
	ActorUID  uint32    `json:"actor_uid" yaml:"actor_uid"`
	CreatedAt time.Time `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time `json:"updated_at" yaml:"updated_at"`
	ErrorCode string    `json:"error_code,omitempty" yaml:"error_code,omitempty"`
}

type identityHost interface {
	ReviewAccountCleanup(context.Context, HostIdentity) (AccountCleanupEvidence, error)
	RemoveAccountCleanup(context.Context, HostIdentity, AccountCleanupEvidence) error
	InspectAccountCleanupAbsent(context.Context, HostIdentity) error
	Select(context.Context, HostIdentity, identityAllocations) (uint32, uint32, error)
	Inspect(context.Context, HostIdentity) (uint32, uint32, bool, error)
	Create(context.Context, HostIdentity) error
}

// PrepareHostIdentity journals intent before account creation. An interrupted
// creation can only adopt the exact machine-marked account. UID/GID are held
// before native creation and remain immutable, including after external deletion.
func (r *Registry) PrepareHostIdentity(ctx context.Context, id string, actor uint32) (HostIdentity, error) {
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	return r.prepareHostIdentityLocked(ctx, id, actor)
}

func (r *Registry) prepareHostIdentityLocked(ctx context.Context, id string, actor uint32) (HostIdentity, error) {
	if err := r.preparationBusy(ctx, id); err != nil {
		return HostIdentity{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if _, err := r.Machine(ctx, id); err != nil {
		return HostIdentity{}, err
	}
	identity, err := r.hostIdentity(ctx, id)
	if err != nil {
		return HostIdentity{}, err
	}
	if identity == nil {
		now := time.Now().UTC()
		identity = &HostIdentity{MachineID: id, Name: "forge-vm-" + id[:16], Stage: "planned", ActorUID: actor, CreatedAt: now, UpdatedAt: now}
		payload, err := json.Marshal(identity)
		if err != nil {
			return HostIdentity{}, err
		}
		if _, err := r.db.ExecContext(ctx, "INSERT INTO host_identities(machine_id,account_name,record) VALUES(?,?,?)", id, identity.Name, payload); err != nil {
			return HostIdentity{}, err
		}
	}
	uid, gid, exists, err := r.identities.Inspect(ctx, *identity)

	if err == nil && identity.Stage == "planned" && identity.UID == 0 && identity.GID == 0 {
		if !exists {
			unavailable, readErr := r.heldIdentityAllocations(ctx)
			if readErr != nil {
				return *identity, readErr
			}
			uid, gid, err = r.identities.Select(ctx, *identity, unavailable)
		}
		if err == nil {
			bound, bindErr := r.bindHostIdentity(ctx, *identity, uid, gid)
			if bindErr != nil {
				return *identity, bindErr
			}
			*identity = bound
		}
	}
	if err == nil {
		err = r.requireHeldHostIdentity(ctx, *identity)
	}
	if err == nil && identity.Stage == "ready" {
		if !exists || uid != identity.UID || gid != identity.GID {
			err = ErrHostIdentity
		}
		if err == nil {
			if identity.ErrorCode != "" {
				identity.ErrorCode, identity.UpdatedAt = "", time.Now().UTC()
				if err := r.saveHostIdentity(ctx, *identity); err != nil {
					return HostIdentity{}, err
				}
			}
			return *identity, nil
		}
	}
	if err == nil && !exists {
		err = r.identities.Create(ctx, *identity)
		if err == nil {
			uid, gid, exists, err = r.identities.Inspect(ctx, *identity)
		}
	}
	if err == nil && (!exists || uid != identity.UID || gid != identity.GID || uid == 0 || gid == 0 || uid == 0xffffffff || gid == 0xffffffff) {
		err = ErrHostIdentity
	}
	if err != nil {
		identity.ErrorCode, identity.UpdatedAt = "host-identity-unavailable", time.Now().UTC()
		return *identity, errors.Join(fmt.Errorf("%w: %w", ErrHostIdentity, err), r.saveHostIdentity(context.WithoutCancel(ctx), *identity))
	}
	identity.UID, identity.GID, identity.Stage = uid, gid, "ready"
	identity.ErrorCode, identity.UpdatedAt = "", time.Now().UTC()
	if err := r.saveHostIdentity(ctx, *identity); err != nil {
		return HostIdentity{}, err
	}
	return *identity, nil
}

func (r *Registry) saveHostIdentity(ctx context.Context, identity HostIdentity) error {
	payload, err := json.Marshal(identity)
	if err != nil {
		return err
	}
	var uid, gid any
	if identity.Stage == "ready" {
		uid, gid = identity.UID, identity.GID
	}
	_, err = r.db.ExecContext(ctx, "UPDATE host_identities SET uid=?,gid=?,record=? WHERE machine_id=?", uid, gid, payload, identity.MachineID)
	return err
}

func (r *Registry) hostIdentity(ctx context.Context, id string) (*HostIdentity, error) {
	var payload []byte
	err := r.db.QueryRowContext(ctx, "SELECT record FROM host_identities WHERE machine_id=?", id).Scan(&payload)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var identity HostIdentity
	if err := json.Unmarshal(payload, &identity); err != nil {
		return nil, err
	}
	return &identity, nil
}

// HostIdentities reads retained identity history without NSS lookups or effects.
// A ready historical record does not prove that its allocation is still held.
// Callers must inspect the current account again before launching a process.
func (r *Registry) HostIdentities(ctx context.Context) ([]HostIdentity, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT record FROM host_identities ORDER BY machine_id")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	result := []HostIdentity{}
	for rows.Next() {
		var payload []byte
		var identity HostIdentity
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(payload, &identity); err != nil {
			return nil, err
		}
		result = append(result, identity)
	}
	return result, rows.Err()
}
