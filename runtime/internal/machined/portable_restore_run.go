package machined

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

//go:embed portable_identity.py
var portableIdentityProgram string

func portableBootRequest(id, phase string) string {
	sum := sha256.Sum256([]byte("portable-restore:" + id + ":" + phase))
	return hex.EncodeToString(sum[:16])
}
func (r *Registry) portableRecoveryAdmission(ctx context.Context, id, request string, actor uint32) error {
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return err
	}
	if machine.Spec.Purpose == BaseBuilderPurpose {
		return r.builderStorageAdmission(ctx, id, request, actor)
	}
	if machine.Spec.Purpose == GenerationClonePurpose || machine.Spec.Purpose == BaseVerificationPurpose && machine.Spec.GenerationID != "" {
		if err := r.generationCloneAdmission(ctx, id, request, actor); err == nil {
			return nil
		}
		return r.completeVerificationBootAdmission(ctx, id, request, actor)
	}
	if err := r.restoreMachineCancellationBusy(ctx, id); err != nil {
		return err
	}
	item, err := scanPortableRestore(r.db.QueryRowContext(ctx, "SELECT "+portableRestoreColumns+" FROM portable_restores WHERE machine_id=? AND actor_uid=?", id, actor))
	if err != nil {
		return err
	}
	if item.Machine == nil || item.Machine.Spec.Purpose != PortableRestorePurpose || item.Root == nil || !item.copiedAllVolumes() {
		return ErrPortableRestore
	}
	if item.Stage == "identity-preparing" && request == portableBootRequest(item.ID, "first") || item.Stage == "activating" && request == portableBootRequest(item.ID, "second") {
		if err := r.checkPortableRelation(ctx, item); err != nil {
			return err
		}
		return r.portableRestoreStorageAdmission(ctx, item)
	}
	return ErrPortableRestore
}
func (r *Registry) preparePortableRestoreDisk(ctx context.Context, request PortableRestoreRequest, actor uint32) (PortableRestore, error) {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	item, err := r.reservePortableRestore(ctx, request, actor)
	if err != nil {
		return item, err
	}
	if err := r.checkPortableRelation(ctx, item); err != nil {
		return item, err
	}
	switch item.Stage {
	case "identity-preparing", "identity-reboot", "activating", "stopping", "ready":
		return item, nil
	}
	if err := r.requireArchiveSpace(ctx, 0, "", "", item.ID); err != nil {
		return item, err
	}
	stage, err := r.openPortableRestoreStage(item, true)
	if err != nil {
		return item, err
	}
	defer func() { _ = stage.Close() }()
	advance := func(next string) error {
		item.Stage, item.UpdatedAt, item.ErrorCode = next, time.Now().UTC(), ""
		return r.savePortableRestore(ctx, item)
	}
	if item.Stage == "extracting" {
		if err := r.extractPortableRestore(ctx, item, stage); err != nil {
			return item, err
		}
		if err := advance("artifacts"); err != nil {
			return item, err
		}
	}
	if item.Stage == "artifacts" {
		if err := r.admitPortableArtifacts(ctx, item, stage); err != nil {
			return item, err
		}
		if err := advance("defining"); err != nil {
			return item, err
		}
	}
	if item.Stage == "defining" {
		item, err = r.definePortableMachine(ctx, item)
		if err != nil {
			return item, err
		}
	}
	if item.Stage == "preparing" {
		rootID := ""
		if len(item.Volumes) > 0 {
			rootID = item.Volumes[0].DestinationID
		}
		root, err := r.prepareRootDiskIDLocked(ctx, item.Machine.ID, actor, rootID)
		if err != nil {
			return item, err
		}
		item.Root = &root
		if err := advance(item.Stage); err != nil {
			return item, err
		}
		for i := 1; i < len(item.Volumes); i++ {
			data, err := r.preparePortableData(ctx, item, i)
			if err != nil {
				return item, err
			}
			item.Volumes[i].Data = &data
			if err := advance(item.Stage); err != nil {
				return item, err
			}
		}
		if err := advance("copying"); err != nil {
			return item, err
		}
	}
	if item.Stage == "copying" {
		if err := r.copyPortableRestoreVolumes(ctx, &item, stage); err != nil {
			return item, err
		}
		if err := advance("identity-preparing"); err != nil {
			return item, err
		}
	}

	return item, nil
}
func (r *Registry) startPortableRestoreBoot(ctx context.Context, item PortableRestore, phase string) (LaunchAttempt, error) {
	return r.startIsolatedBoot(ctx, *item.Machine, item.ActorUID, item.ID, phase)
}
func (r *Registry) startIsolatedBoot(ctx context.Context, machine Machine, actor uint32, operation, phase string) (LaunchAttempt, error) {
	if _, err := r.PrepareHostIdentity(ctx, machine.ID, actor); err != nil {
		return LaunchAttempt{}, err
	}
	attempt, err := r.scheduleMachineStart(ctx, machine.ID, portableBootRequest(operation, phase), actor, false, portableRestoreMode)
	if err != nil || launchTerminal(attempt.Stage) {
		return attempt, errors.Join(ErrPortableRestore, err)
	}
	attempt, err = r.waitLaunch(ctx, attempt, "control")
	if err != nil || attempt.Desired != "running" || !attempt.Process.ControlReady || attempt.Plan.Network != nil {
		return attempt, errors.Join(ErrPortableRestore, err)
	}
	return attempt, nil
}
func (r *Registry) preparePortableIdentity(ctx context.Context, item PortableRestore, attempt LaunchAttempt) (PortableIdentityPreparation, error) {
	return r.prepareCopiedIdentity(ctx, item.ID, item.RecipeSHA256, item.Archive.Manifest.Machine, item.Archive.Manifest.Volumes[0], attempt)
}
func (r *Registry) prepareCopiedIdentity(ctx context.Context, id, recipe string, source runtimebackup.Machine, sourceRoot runtimebackup.Volume, attempt LaunchAttempt) (PortableIdentityPreparation, error) {
	r.guestIdentityMu.Lock()
	defer r.guestIdentityMu.Unlock()
	binding := identityBinding(attempt)
	sum := sha256.Sum256([]byte(portableIdentityProgram))
	if hex.EncodeToString(sum[:]) != recipe {
		return PortableIdentityPreparation{}, ErrPortableRestore
	}
	binding.RecipeSHA256 = recipe
	requested := PortableIdentityPreparation{Binding: binding, RestoreID: id, Source: source, SourceRoot: sourceRoot}
	raw, err := json.Marshal(requested)
	if err != nil {
		return requested, err
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		return requested, err
	}
	var output, diagnostic preparationOutput
	result, err := guestcontrol.Execute(ctx, connection, guestcontrol.Request{Method: "exec", ExpectedBootID: binding.GuestBootID, User: "root", Directory: "/", Argv: []string{"/usr/bin/python3", "-I", "-c", portableIdentityProgram, string(raw), portableIdentityProgram, guestIdentityProgram}, Environment: map[string]string{"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}}, guestcontrol.Streams{Output: &output, Error: &diagnostic})
	if err != nil || result.ExitCode != 0 || result.Ready.BootID != binding.GuestBootID {
		return requested, errors.Join(ErrPortableRestore, err)
	}
	var prepared PortableIdentityPreparation
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&prepared) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || prepared.Binding != binding || prepared.RestoreID != id || prepared.Source != requested.Source || prepared.SourceRoot != requested.SourceRoot {
		return prepared, ErrPortableRestore
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil || current.Desired != "running" || current.Process.GuestBootID != binding.GuestBootID || current.Process.InvocationID != binding.InvocationID {
		return prepared, errors.Join(ErrPortableRestore, err)
	}
	return prepared, nil
}
func (r *Registry) stopPortableRestoreBoot(ctx context.Context, item PortableRestore, id string) error {
	return r.stopIsolatedBoot(ctx, item.Machine.ID, item.ActorUID, id)
}
func (r *Registry) stopIsolatedBoot(ctx context.Context, machine string, actor uint32, id string) error {
	attempt, err := r.launchAttempt(ctx, id)
	if err != nil {
		return err
	}
	if !launchTerminal(attempt.Stage) {
		attempt, err = r.stopMachine(ctx, machine, false, actor, portableRestoreMode)
		if err != nil {
			return err
		}
	}
	if attempt.Stage != "stopped" || attempt.ForcedStop {
		return ErrPortableRestore
	}
	observation, err := r.launcher.Observe(ctx, attempt)
	if err != nil || !observation.Inactive {
		return errors.Join(ErrPortableRestore, err)
	}
	return nil
}

// RestorePortableBackup retains the archive and fences its new destination until
// complete raw readback, isolated identity preparation, a different cold boot,
// fresh identity activation and positively observed graceful stop all pass.
func (r *Registry) RestorePortableBackup(ctx context.Context, request PortableRestoreRequest, actor uint32) (item PortableRestore, resultErr error) {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	finish, err := r.beginPortableRestoreOperation(ctx, portableRestoreKey{actor, request.RequestID}, false, stop)
	if err != nil {
		return item, err
	}
	defer finish()
	review, reviewErr := r.ReviewPortableRestore(ctx, request.ImportID, actor)
	if reviewErr != nil {
		return item, reviewErr
	}
	ctx, cancel := context.WithTimeout(ctx, rootRestoreTimeout(4*review.RequiredHostBytes))
	defer cancel()
	defer func() {
		if resultErr == nil || item.ID == "" {
			return
		}
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		durable, err := r.portableRestore(cleanup, item.ID, actor)
		if err != nil {
			resultErr = errors.Join(resultErr, err)
			return
		}
		if durable.Stage == "ready" {
			return
		}
		durable.ErrorCode = "portable-restore-" + durable.Stage + "-incomplete"
		durable.UpdatedAt = time.Now().UTC()
		resultErr = errors.Join(resultErr, r.savePortableRestore(cleanup, durable))
		item = durable
	}()
	item, err = r.preparePortableRestoreDisk(ctx, request, actor)
	if err != nil {
		return item, err
	}
	advance := func(next string) error {
		item.Stage, item.UpdatedAt, item.ErrorCode = next, time.Now().UTC(), ""
		return r.savePortableRestore(ctx, item)
	}
	if item.Stage == "identity-preparing" {
		first, err := r.startPortableRestoreBoot(ctx, item, "first")
		if err != nil {
			return item, err
		}
		if item.FirstAttemptID != "" && item.FirstAttemptID != first.ID {
			return item, ErrPortableRestore
		}
		item.FirstAttemptID = first.ID
		if err := advance(item.Stage); err != nil {
			return item, err
		}
		prepared, err := r.preparePortableIdentity(ctx, item, first)
		if err != nil {
			return item, err
		}
		item.Preparation = &prepared
		if err := advance("identity-reboot"); err != nil {
			return item, err
		}
	}
	if item.Stage == "identity-reboot" {
		if err := r.stopPortableRestoreBoot(ctx, item, item.FirstAttemptID); err != nil {
			return item, err
		}
		if err := advance("activating"); err != nil {
			return item, err
		}
	}
	if item.Stage == "activating" {
		second, err := r.startPortableRestoreBoot(ctx, item, "second")
		if err != nil {
			return item, err
		}
		if second.Process.GuestBootID == item.Preparation.Binding.GuestBootID || second.ID == item.FirstAttemptID {
			return item, ErrPortableRestore
		}
		if item.SecondAttemptID != "" && item.SecondAttemptID != second.ID {
			return item, ErrPortableRestore
		}
		item.SecondAttemptID = second.ID
		if err := advance(item.Stage); err != nil {
			return item, err
		}
		if err := r.activateGuestBoot(ctx, second); err != nil {
			return item, err
		}
		identity, err := scanInstanceIdentity(r.db.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", item.Machine.ID))
		if err != nil {
			return item, err
		}
		item.Identity = &identity
		if item.Archive.Manifest.Schema == 2 {
			checked, err := r.checkPortableGuestStorage(ctx, item, second)
			if err != nil {
				return item, err
			}
			item.StorageCheck = &checked
		}
		if err := advance("stopping"); err != nil {
			return item, err
		}
	}
	if item.Stage == "stopping" {
		if err := r.stopPortableRestoreBoot(ctx, item, item.SecondAttemptID); err != nil {
			return item, err
		}
		if err := advance("ready"); err != nil {
			return item, err
		}
	}
	return item, nil
}

// The retained immutable archive, extraction and generated source identities
// intentionally outlive success. Destruction owns their later checked removal.
