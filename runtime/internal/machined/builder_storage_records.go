package machined

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
)

func builderStorageAction(phase string) string {
	if strings.HasPrefix(phase, "initialize-") {
		return "initialize"
	}
	return "verify"
}

func validateBuilderStorageProgress(b BuilderStorage) error {
	switch b.Stage {
	case "preparing", "initializing", "rebooting", "verifying", "stopping", "ready":
	default:
		return ErrBuilderStorage
	}
	if b.Stage != "preparing" && (b.Layout == nil || b.Root == nil || len(b.Data) != len(b.Filesystems)) || len(b.Boots) > 64 || len(b.Boots) > 0 && b.Layout == nil {
		return ErrBuilderStorage
	}
	initialized := ""
	for i, boot := range b.Boots {
		if boot.Phase != fmt.Sprintf("initialize-%d", i) && boot.Phase != fmt.Sprintf("verify-%d", i) || boot.RequestID != portableBootRequest(b.ID, boot.Phase) || boot.AttemptID != "" && !importIDPattern.MatchString(boot.AttemptID) {
			return ErrBuilderStorage
		}
		if boot.Receipt == nil {
			continue
		}
		c := boot.Receipt
		action := builderStorageAction(boot.Phase)
		binding := c.Binding
		if boot.AttemptID == "" || c.OwnerID != b.ID || c.Action != action || c.StorageSHA256 != layoutDigest(b.Layout) || !reflect.DeepEqual(c.Filesystems, b.Filesystems) || binding.GuestInstanceBinding != (GuestInstanceBinding{MachineID: b.Machine.ID, RootID: b.Root.ID, RootGUID: b.Root.GUID, Name: b.Machine.Spec.Name}) || binding.AttemptID != boot.AttemptID || binding.RecipeSHA256 != b.RecipeSHA256 || !bootIDPattern.MatchString(binding.HostBootID) || !bootIDPattern.MatchString(binding.GuestBootID) || !importIDPattern.MatchString(binding.InvocationID) || validateStorageDevices(b.Layout, c.Devices, 2) != nil {
			return ErrBuilderStorage
		}
		if action == "initialize" {
			if initialized != "" {
				return ErrBuilderStorage
			}
			initialized = binding.GuestBootID
		} else if initialized == "" || binding.GuestBootID == initialized {
			return ErrBuilderStorage
		}
	}
	if b.Stage == "rebooting" || b.Stage == "verifying" || b.Stage == "stopping" || b.Stage == "ready" {
		if initialized == "" {
			return ErrBuilderStorage
		}
	}
	if b.Stage == "stopping" || b.Stage == "ready" {
		if len(b.Boots) < 2 || b.Boots[len(b.Boots)-1].Receipt == nil || builderStorageAction(b.Boots[len(b.Boots)-1].Phase) != "verify" {
			return ErrBuilderStorage
		}
	}
	return nil
}

func (r *Registry) checkBuilderStorageRelations(ctx context.Context, b BuilderStorage) error {
	machine, err := r.Machine(ctx, b.Machine.ID)
	if err != nil || machine != b.Machine {
		return errors.Join(ErrBuilderStorage, err)
	}
	rows, err := r.db.QueryContext(ctx, "SELECT position,volume_id,volume_key,capacity_bytes,filesystem_uuid FROM builder_storage_members WHERE builder_id=? ORDER BY position", b.ID)
	if err != nil {
		return err
	}
	i := 0
	for rows.Next() {
		var position int
		var id, key, uuid string
		var capacity int64
		if err := rows.Scan(&position, &id, &key, &capacity, &uuid); err != nil {
			_ = rows.Close()
			return err
		}
		if position != i || i >= len(b.VolumeIDs) || id != b.VolumeIDs[i] || i == 0 && (key != "" || uuid != "" || capacity != int64(b.Request.Spec.DiskGiB)<<30) || i > 0 && (key != b.Filesystems[i-1].Key || uuid != b.Filesystems[i-1].UUID || capacity != b.Filesystems[i-1].Bytes) {
			_ = rows.Close()
			return ErrBuilderStorage
		}
		i++
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil || i != len(b.VolumeIDs) {
		return errors.Join(ErrBuilderStorage, err)
	}
	root, err := r.rootDisk(ctx, machine.ID)
	if err != nil || root == nil && b.Root != nil {
		return errors.Join(ErrBuilderStorage, err)
	}
	if root != nil && (root.ID != b.VolumeIDs[0] || root.ActorUID != b.ActorUID || root.StoreID != b.StoreID || root.CapacityBytes != int64(b.Request.Spec.DiskGiB)<<30 || root.GenerationID != "" || root.CloneSource != (VolumeCloneOrigin{}) || b.Root != nil && *root != *b.Root) {
		return ErrBuilderStorage
	}
	data, err := r.dataVolumes(ctx, machine.ID)
	if err != nil || len(data) > len(b.Filesystems) {
		return errors.Join(ErrBuilderStorage, err)
	}
	for _, d := range data {
		found := false
		for _, f := range b.Filesystems {
			if d.ID == f.VolumeID && d.Key == f.Key && d.CapacityBytes == f.Bytes && d.StoreID == b.StoreID && d.ActorUID == b.ActorUID && d.RequestID == d.ID && d.CloneSource == (VolumeCloneOrigin{}) {
				found = true
			}
		}
		if !found {
			return ErrBuilderStorage
		}
	}
	for _, expected := range b.Data {
		found := false
		for _, actual := range data {
			if expected == actual {
				found = true
			}
		}
		if !found {
			return ErrBuilderStorage
		}
	}
	if b.Layout != nil {
		layout, err := r.storageLayout(ctx, b.LayoutID)
		if err != nil || !reflect.DeepEqual(layout, *b.Layout) {
			return errors.Join(ErrBuilderStorage, err)
		}
	}
	for _, boot := range b.Boots {
		a, err := scanLaunch(r.db.QueryRowContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE actor_uid=? AND request_id=?", b.ActorUID, boot.RequestID))
		if errors.Is(err, sql.ErrNoRows) && boot.AttemptID == "" && boot.Receipt == nil {
			continue
		}
		if err != nil || !builderStorageLaunchMatches(b, boot, a) || boot.Receipt != nil && (boot.Receipt.Binding != builderStorageBinding(b, a)) {
			return errors.Join(ErrBuilderStorage, err)
		}
	}
	return nil
}

func builderStorageLaunchMatches(b BuilderStorage, boot BuilderStorageBoot, a LaunchAttempt) bool {
	return b.Root != nil && b.Layout != nil && a.MachineID == b.Machine.ID && a.ActorUID == b.ActorUID && a.RequestID == boot.RequestID && (boot.AttemptID == "" || boot.AttemptID == a.ID) && a.Mode == portableRestoreMode && a.ResumeGenerationID == "" && a.Plan.Network == nil && a.Plan.Spec == b.Machine.Spec && a.Plan.Root == *b.Root && layoutDigest(a.Plan.StorageLayout) == layoutDigest(b.Layout) && validBuilderStorageBootArguments(a.Plan) && builderBootArgument(a.Plan, "sw.builder_storage=") == b.ID
}

func builderStorageBinding(b BuilderStorage, a LaunchAttempt) GuestActivationBinding {
	binding := identityBinding(a)
	binding.RecipeSHA256 = b.RecipeSHA256
	return binding
}
