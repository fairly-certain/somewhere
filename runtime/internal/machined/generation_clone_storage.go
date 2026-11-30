package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"
)

func (r *Registry) checkCloneDestination(ctx context.Context, c GenerationClone) error {
	root, err := r.rootDisk(ctx, c.Machine.ID)
	if err != nil {
		return err
	}
	if root != nil {
		if root.ID != c.VolumeIDs[0] || root.CloneSource != cloneVolumeOrigin(c.Source, 0) || root.MachineID != c.Machine.ID || root.StoreID != c.Source.Layout.Storage.Volumes[0].StoreID || root.ActorUID != c.ActorUID {
			return ErrGenerationClone
		}
		if c.Root != nil && (root.GUID != c.Root.GUID || root.Stage != "ready" || root.OriginGUID != c.Root.OriginGUID) {
			return ErrGenerationClone
		}
	} else if c.Root != nil {
		return ErrGenerationClone
	}
	data, err := r.dataVolumes(ctx, c.Machine.ID)
	if err != nil {
		return err
	}
	for _, d := range data {
		found := c.Stage == "ready" && d.CloneSource == (VolumeCloneOrigin{})
		for i, id := range c.VolumeIDs {
			if i == 0 || id != d.ID {
				continue
			}
			found = root != nil && root.Stage == "ready" && d.CloneSource == cloneVolumeOrigin(c.Source, i) && d.Key == c.Source.Layout.Storage.Volumes[i].Key && d.ActorUID == c.ActorUID && d.RequestID == d.ID && d.StoreID == root.StoreID
		}
		if !found {
			return ErrGenerationClone
		}
	}
	for _, expected := range c.Data {
		found := false
		for _, d := range data {
			if d.ID == expected.ID && d.GUID == expected.GUID && d.Stage == "ready" {
				found = true
			}
		}
		if !found {
			return ErrGenerationClone
		}
	}
	if c.Layout != nil {
		p, err := r.storageLayout(ctx, c.Layout.ID)
		if err != nil || !reflect.DeepEqual(p, *c.Layout) {
			return errors.Join(ErrGenerationClone, err)
		}
	}
	if c.Preparation != nil {
		first, err := r.checkedCloneBoot(ctx, c, c.FirstAttemptID, "first")
		if err != nil {
			return err
		}
		expected := identityBinding(first)
		expected.RecipeSHA256 = c.RecipeSHA256
		if c.Preparation.Binding != expected {
			return ErrGenerationClone
		}
	}
	if c.Identity != nil {
		actual, err := scanInstanceIdentity(r.db.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", c.Machine.ID))
		if err != nil || !reflect.DeepEqual(actual, *c.Identity) {
			return errors.Join(ErrGenerationClone, err)
		}
	}
	if c.StorageCheck != nil {
		second, err := r.checkedCloneBoot(ctx, c, c.SecondAttemptID, "second")
		if err != nil {
			return err
		}
		expected := identityBinding(second)
		expected.RecipeSHA256 = c.StorageCheck.Binding.RecipeSHA256
		if c.StorageCheck.Binding != expected {
			return ErrGenerationClone
		}
	}
	return nil
}
func (r *Registry) checkedCloneBoot(ctx context.Context, c GenerationClone, id, phase string) (LaunchAttempt, error) {
	a, err := r.launchAttempt(ctx, id)
	if err != nil || c.Root == nil || c.Layout == nil || a.MachineID != c.Machine.ID || a.ActorUID != c.ActorUID || a.Mode != portableRestoreMode || a.Plan.Spec != c.Machine.Spec || a.RequestID != portableBootRequest(c.ID, phase) || a.Plan.Root != *c.Root || a.Plan.Network != nil || layoutDigest(a.Plan.StorageLayout) != layoutDigest(c.Layout) {
		return LaunchAttempt{}, errors.Join(ErrGenerationClone, err)
	}
	return a, nil
}
func (r *Registry) reserveGenerationClone(ctx context.Context, q GenerationCloneRequest, actor uint32, binding cloneSourceBinding) (GenerationClone, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM generation_clones WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id)
	if err == nil {
		c, err := r.generationClone(ctx, id)
		if err != nil || c.Request != q || c.sourceBinding() != binding {
			return GenerationClone{}, errors.Join(ErrGenerationClone, err)
		}
		if err := r.destructionBusy(ctx, c.Machine.ID); err != nil {
			return GenerationClone{}, err
		}
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return GenerationClone{}, err
	}
	g, err := r.diskGeneration(ctx, q.GenerationID)
	if errors.Is(err, sql.ErrNoRows) {
		return GenerationClone{}, errors.Join(ErrGenerationClone, fmt.Errorf("disk generation %s is unknown to this runtime", q.GenerationID))
	}
	if err != nil {
		return GenerationClone{}, errors.Join(ErrGenerationClone, err)
	}
	if g.Stage != "ready" || g.SuspensionID != "" || (binding.CandidateID == "") != (g.SealID == "") {
		return GenerationClone{}, errors.Join(ErrGenerationClone, fmt.Errorf("disk generation %s is %s", g.ID, generationCloneSourceState(g, binding)))
	}
	var sourceFilesystems []CleanRoot
	if binding.CandidateID != "" {
		b, err := r.baseGeneration(ctx, binding.CandidateID)
		if err != nil || b.DiskGenerationID != g.ID || b.SnapshotSetSHA256 != sealingDigest(g) {
			return GenerationClone{}, errors.Join(ErrGenerationClone, err)
		}
		capture, err := scanBuilderCapture(r.db.QueryRowContext(ctx, "SELECT "+builderCaptureColumns+" FROM builder_seal_captures WHERE reservation_id=?", b.CaptureID))
		if err != nil || capture.Complete == nil {
			return GenerationClone{}, errors.Join(ErrGenerationClone, err)
		}
		sourceFilesystems = capture.Complete.Filesystems
	}
	if err := r.destructionBusy(ctx, g.Machine.ID); err != nil {
		return GenerationClone{}, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.Stage != "ready" || store.ID != g.Layout.Storage.Volumes[0].StoreID {
		return GenerationClone{}, errors.Join(ErrGenerationClone, err)
	}
	if err := r.verifyDiskGeneration(ctx, *store, g); err != nil {
		return GenerationClone{}, failedAt(cloneStepSourceStorage, err)
	}
	id, err = newResourceID()
	if err != nil {
		return GenerationClone{}, err
	}
	layoutID, err := newResourceID()
	if err != nil {
		return GenerationClone{}, err
	}
	now := time.Now().UTC()
	c := GenerationClone{CandidateID: binding.CandidateID, PublicationID: binding.PublicationID, SourceFilesystems: sourceFilesystems, ID: id, ActorUID: actor, Request: q, Source: g, LayoutID: layoutID, Stage: "preparing", RecipeSHA256: digest([]byte(portableIdentityProgram)), CreatedAt: now, UpdatedAt: now}
	for range g.Snapshots {
		id, err := newResourceID()
		if err != nil {
			return GenerationClone{}, err
		}
		c.VolumeIDs = append(c.VolumeIDs, id)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return c, err
	}
	defer func() { _ = tx.Rollback() }()
	defined, err := r.defineMachineTx(ctx, tx, DefineMachineRequest{RequestID: c.ID, Spec: binding.machineSpec(q, g)}, actor)
	if err != nil {
		return c, err
	}
	c.Machine = defined.Machine
	if err := validateGenerationClone(c); err != nil {
		return c, err
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return c, err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO generation_clones(id,generation_id,machine_id,actor_uid,request_id,stage,record,candidate_id,publication_id) VALUES(?,?,?,?,?,'preparing',?,?,?)", c.ID, g.ID, c.Machine.ID, actor, q.RequestID, raw, sql.NullString{String: binding.CandidateID, Valid: binding.CandidateID != ""}, sql.NullString{String: binding.PublicationID, Valid: binding.PublicationID != ""}); err != nil {
		return c, err
	}
	for i, id := range c.VolumeIDs {
		raw, err := json.Marshal(cloneVolumeOrigin(g, i))
		if err != nil {
			return c, err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO generation_clone_members(clone_id,position,destination_id,source_snapshot_id,origin) VALUES(?,?,?,?,?)", c.ID, i, id, g.Snapshots[i].ID, raw); err != nil {
			return c, err
		}
	}
	return c, tx.Commit()
}
func (r *Registry) prepareGenerationClone(ctx context.Context, q GenerationCloneRequest, actor uint32, binding cloneSourceBinding) (c GenerationClone, resultErr error) {
	step := cloneStepSourceGeneration
	defer func() { resultErr = failedAt(step, resultErr) }()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	c, err := r.reserveGenerationClone(ctx, q, actor, binding)
	if err != nil {
		return c, err
	}
	if c.Stage != "preparing" {
		return c, nil
	}
	if err := r.preparationBusy(ctx, c.Machine.ID); err != nil {
		return c, err
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return c, errors.Join(ErrGenerationClone, err)
	}
	step = cloneStepSourceStorage
	if err := r.verifyDiskGeneration(ctx, *store, c.Source); err != nil {
		return c, err
	}
	step = cloneStepRootVolume
	origin, err := r.resolveDesiredOrigin(ctx, c.Machine, *store)
	if err != nil {
		return c, err
	}
	root, err := r.rootDisk(ctx, c.Machine.ID)
	if err != nil {
		return c, err
	}
	if root != nil && root.Stage == "ready" {
		_, err = r.diskHost.InspectRoot(ctx, *store, origin, *root)
	} else {
		var ready RootDisk
		ready, err = r.prepareRootFromOrigin(ctx, c.Machine, *store, origin, root, actor, c.VolumeIDs[0])
		root = &ready
	}
	if err != nil {
		return c, err
	}
	c.Root = root
	if err := r.saveGenerationClone(ctx, c); err != nil {
		return c, err
	}
	step = cloneStepDataVolumes
	for i := 1; i < len(c.VolumeIDs); i++ {
		v := c.Source.Layout.Storage.Volumes[i]
		data, err := r.reserveCloneDataVolume(ctx, c.Machine, *store, DataVolumeRequest{RequestID: c.VolumeIDs[i], Key: v.Key, CapacityBytes: v.Bytes}, actor, c.VolumeIDs[i], cloneVolumeOrigin(c.Source, i))
		if err != nil {
			return c, err
		}
		data, err = r.prepareDataVolumeLocked(ctx, *store, data)
		if err != nil {
			return c, err
		}
		if len(c.Data) < i {
			c.Data = append(c.Data, data)
		} else {
			c.Data[i-1] = data
		}
		if err := r.saveGenerationClone(ctx, c); err != nil {
			return c, err
		}
	}
	step = cloneStepStorageLayout
	if err := r.inspectSelectedStorage(ctx, *store, c.storage(), c.Data); err != nil {
		return c, err
	}
	layout, err := r.storageLayout(ctx, c.LayoutID)
	if errors.Is(err, sql.ErrNoRows) {
		layout = StorageLayout{ID: c.LayoutID, MachineID: c.Machine.ID, ActorUID: actor, RequestID: c.ID, Storage: c.storage(), PublishedAt: time.Now().UTC()}
		err = r.commitStorageLayout(ctx, layout)
	}
	if err != nil {
		return c, err
	}
	c.Layout = &layout
	step = cloneStepFilesystems
	fs, err := r.diskHost.InspectCleanRoot(ctx, *store, origin, *root)
	if err != nil {
		return c, err
	}
	c.Filesystem = fs
	if c.CandidateID != "" {
		c.Filesystems = []CleanRoot{fs}
		for _, data := range c.Data {
			clean, err := r.diskHost.InspectCleanData(ctx, *store, data)
			if err != nil {
				return c, err
			}
			c.Filesystems = append(c.Filesystems, clean)
		}
		if len(c.Filesystems) != len(c.SourceFilesystems) {
			return c, errors.Join(ErrGenerationClone, fmt.Errorf("clone has %d filesystems and its sealed source %d", len(c.Filesystems), len(c.SourceFilesystems)))
		}
		for i, clean := range c.Filesystems {
			if !validCleanFilesystem(clean, c.Source.Layout.Storage.Volumes[i].Bytes) || clean.UUID != c.SourceFilesystems[i].UUID {
				return c, errors.Join(ErrGenerationClone, fmt.Errorf("clone filesystem %d differs from its sealed source", i))
			}
		}
	}
	c.Stage, c.UpdatedAt, c.ErrorCode = "identity-preparing", time.Now().UTC(), ""
	return c, r.saveGenerationClone(ctx, c)
}
func (r *Registry) generationCloneAdmission(ctx context.Context, machine, request string, actor uint32) error {
	c, err := r.cloneForMachine(ctx, machine)
	if err != nil || c == nil || c.ActorUID != actor || c.Layout == nil || c.Stage != "identity-preparing" && c.Stage != "activating" {
		return errors.Join(ErrGenerationClone, err)
	}
	phase := "first"
	if c.Stage == "activating" {
		phase = "second"
	}
	if request != portableBootRequest(c.ID, phase) {
		return ErrGenerationClone
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || head.Layout == nil || !reflect.DeepEqual(head.Layout, c.Layout) {
		return errors.Join(ErrGenerationClone, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil {
		return errors.Join(ErrGenerationClone, err)
	}
	return r.inspectSelectedStorage(ctx, *store, c.storage(), c.Data)
}

// Destruction may retire a positively owned isolated boot before activation.
// It still proves native inactivity and uses the ordinary fixed force policy.
func (r *Registry) generationCloneStartingAttempt(ctx context.Context, a LaunchAttempt) bool {
	c, err := r.cloneForMachine(ctx, a.MachineID)
	if err != nil || c == nil || c.Root == nil || c.Layout == nil {
		return false
	}
	return a.Mode == portableRestoreMode && a.Stage == "starting" && a.Desired == "running" && a.ActorUID == c.ActorUID && a.Plan.Spec == c.Machine.Spec && a.Plan.Root == *c.Root && a.Plan.Network == nil && layoutDigest(a.Plan.StorageLayout) == layoutDigest(c.Layout) && (a.RequestID == portableBootRequest(c.ID, "first") || a.RequestID == portableBootRequest(c.ID, "second"))
}

// generationCloneSourceState says why a recorded generation cannot be a source.
func generationCloneSourceState(g DiskGeneration, binding cloneSourceBinding) string {
	switch {
	case g.Stage != "ready":
		return "still " + g.Stage
	case g.SuspensionID != "":
		return "owned by suspension " + g.SuspensionID
	case binding.CandidateID == "":
		return "sealed by builder seal " + g.SealID + " and clones only through its published candidate"
	default:
		return "not sealed, so it is not a published candidate's generation"
	}
}
