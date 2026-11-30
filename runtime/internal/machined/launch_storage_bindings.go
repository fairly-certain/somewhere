package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
)

func layoutDigest(layout *StorageLayout) string {
	if layout == nil {
		return ""
	}
	raw, err := json.Marshal(layout)
	if err != nil {
		return ""
	}
	return digest(raw)
}
func matchesLaunchStorage(plan LaunchReview) bool {
	mapping, err := mapLaunchStorage(plan.PoolName, plan.Root, plan.StorageLayout)
	if err != nil {
		return false
	}
	actual, err := json.Marshal(plan.BootConfig["drives"])
	if err != nil {
		return false
	}
	expected, err := json.Marshal(mapping.drives)
	return err == nil && bytes.Equal(actual, expected)
}
func matchesLaunchDevicePolicy(plan LaunchReview) bool {
	mapping, err := mapLaunchStorage(plan.PoolName, plan.Root, plan.StorageLayout)
	if err != nil {
		return false
	}
	expected := append([]string{"DeviceAllow=/dev/kvm rwm", "DeviceAllow=/dev/net/tun rwm", "DeviceAllow=/dev/userfaultfd m"}, mapping.permissions...)
	var actual []string
	for line := range strings.SplitSeq(plan.Unit, "\n") {
		if strings.HasPrefix(line, "DeviceAllow=") {
			actual = append(actual, line)
		}
	}
	return reflect.DeepEqual(actual, expected)
}
func validateFrozenLaunchStorage(plan LaunchReview, id, sha sql.NullString) error {
	if !plan.PoolName.valid() {
		return ErrLaunchConflict
	}
	if plan.StorageLayout == nil {
		if id.Valid || sha.Valid {
			return ErrLaunchConflict
		}
		return nil
	}
	if !id.Valid || !sha.Valid || id.String != plan.StorageLayout.ID || sha.String != layoutDigest(plan.StorageLayout) || plan.StorageLayout.MachineID != plan.MachineID || plan.Root.MachineID != plan.MachineID || !matchesLaunchStorage(plan) || !matchesLaunchDevicePolicy(plan) {
		return ErrLaunchConflict
	}
	return nil
}
func (r *Registry) launchStorageBinding(ctx context.Context, plan LaunchReview) (sql.NullString, sql.NullString, error) {
	if plan.StorageLayout == nil {
		return sql.NullString{}, sql.NullString{}, nil
	}
	id := sql.NullString{String: plan.StorageLayout.ID, Valid: true}
	sha := sql.NullString{String: layoutDigest(plan.StorageLayout), Valid: true}
	if err := validateFrozenLaunchStorage(plan, id, sha); err != nil {
		return id, sha, err
	}
	current, err := r.storageLayout(ctx, id.String)
	if err != nil || !reflect.DeepEqual(current, *plan.StorageLayout) {
		return id, sha, errors.Join(ErrLaunchConflict, err)
	}
	return id, sha, nil
}

// This metadata check precedes cold intent under launchMu. Native inspection
// follows outside that lock. The pending launch then excludes layout changes.
func (r *Registry) launchStorageSelection(ctx context.Context, machine string) (*StorageLayout, error) {
	head, err := r.StorageHead(ctx, machine)
	if err != nil {
		return nil, err
	}
	if head.Layout == nil {
		return nil, r.stagedDataVolumes(ctx, machine)
	}
	root, err := r.rootDisk(ctx, machine)
	if err != nil || root == nil || root.Stage != "ready" {
		return nil, errors.Join(ErrStorageLayout, err)
	}
	if _, _, err := r.selectedStorageVolumes(ctx, *root, head.Layout); err != nil {
		return nil, err
	}
	return head.Layout, nil
}
