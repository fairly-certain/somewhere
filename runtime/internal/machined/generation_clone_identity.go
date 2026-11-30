package machined

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/runtimebackup"
)

func cloneIdentitySource(c GenerationClone) (runtimebackup.Machine, runtimebackup.Volume) {
	m := c.Source.Machine
	v := c.Source.Layout.Storage.Volumes[0]
	return runtimebackup.Machine{SourceID: m.ID, Name: m.Spec.Name, Architecture: m.Architecture, CPUs: m.Spec.CPUs, MemoryMiB: m.Spec.MemoryMiB, GuestUser: m.GuestUser, GuestProtocol: m.GuestProtocol, KernelRelease: m.KernelRelease}, runtimebackup.Volume{ID: v.ID, Role: "root", SourceGUID: v.GUID, Bytes: v.Bytes}
}
func validateCloneIdentity(c GenerationClone) error {
	source := c.Source.Machine
	if c.Machine.Architecture != source.Architecture || c.Machine.GuestUser != source.GuestUser || c.Machine.GuestProtocol != source.GuestProtocol || c.Machine.RuntimeVersion != source.RuntimeVersion || c.Machine.KernelRelease != source.KernelRelease {
		return ErrGenerationClone
	}
	if c.FirstAttemptID != "" && !importIDPattern.MatchString(c.FirstAttemptID) || c.SecondAttemptID != "" && (!importIDPattern.MatchString(c.SecondAttemptID) || c.FirstAttemptID == c.SecondAttemptID) {
		return ErrGenerationClone
	}
	if c.Stage != "preparing" || c.Filesystem != (CleanRoot{}) {
		f := c.Filesystem
		if c.Root == nil || f.Bytes != c.Root.CapacityBytes || !importIDPattern.MatchString(f.UUID) || f.UUID == "00000000000000000000000000000000" || !artifactDigestPattern.MatchString(f.SuperblockSHA256) || f.BlockSize < 1024 || f.BlockSize > 65536 || f.BlockSize&(f.BlockSize-1) != 0 || f.Bytes%int64(f.BlockSize) != 0 {
			return ErrGenerationClone
		}
	}
	if c.Preparation != nil {
		p := c.Preparation
		m, v := cloneIdentitySource(c)
		if c.Root == nil || p.RestoreID != c.ID || p.Source != m || p.SourceRoot != v || p.Binding.GuestInstanceBinding != (GuestInstanceBinding{MachineID: c.Machine.ID, RootID: c.Root.ID, RootGUID: c.Root.GUID, Name: c.Request.Name}) || p.Binding.AttemptID != c.FirstAttemptID || p.Binding.RecipeSHA256 != c.RecipeSHA256 || !bootIDPattern.MatchString(p.Binding.HostBootID) || !bootIDPattern.MatchString(p.Binding.GuestBootID) || !importIDPattern.MatchString(p.Binding.InvocationID) || !importIDPattern.MatchString(p.OldMachineID) || p.OldMachineID == "00000000000000000000000000000000" || len(p.OldPublicKeys) != 0 && len(p.OldPublicKeys) != 3 {
			return ErrGenerationClone
		}
		for _, k := range []string{"rsa", "ecdsa", "ed25519"} {
			if len(p.OldPublicKeys) > 0 && !artifactDigestPattern.MatchString(p.OldPublicKeys[k]) {
				return ErrGenerationClone
			}
		}
	}
	if c.Stage == "identity-reboot" || c.Stage == "activating" || c.Stage == "stopping" || c.Stage == "ready" {
		if c.Preparation == nil {
			return ErrGenerationClone
		}
	}
	if c.Identity != nil {
		if c.Preparation == nil || c.Root == nil || validateInstanceIdentity(*c.Identity) != nil || c.Identity.Binding != (GuestInstanceBinding{MachineID: c.Machine.ID, RootID: c.Root.ID, RootGUID: c.Root.GUID, Name: c.Request.Name}) || c.Identity.GuestMachineID == c.Preparation.OldMachineID {
			return ErrGenerationClone
		}
		for k, v := range c.Preparation.OldPublicKeys {
			if c.Identity.PublicKeys[k] == v {
				return ErrGenerationClone
			}
		}
	}
	if c.StorageCheck != nil {
		if c.Identity == nil || c.Layout == nil || c.Preparation == nil || c.StorageCheck.Binding.GuestBootID == c.Preparation.Binding.GuestBootID || validateCopiedStorageCheck(c.Layout, *c.Identity, c.SecondAttemptID, *c.StorageCheck) != nil {
			return ErrGenerationClone
		}
	}
	if c.Stage == "stopping" || c.Stage == "ready" {
		if c.Identity == nil || c.StorageCheck == nil || !importIDPattern.MatchString(c.SecondAttemptID) {
			return ErrGenerationClone
		}
	}
	return nil
}

// CloneDiskGeneration creates independent writable volumes and admits normal
// use only after two isolated boots, fresh identity, checked mounts and stop.
func (r *Registry) CloneDiskGeneration(ctx context.Context, q GenerationCloneRequest, actor uint32) (GenerationClone, error) {
	return r.cloneDiskGeneration(ctx, q, actor, cloneSourceBinding{})
}
func (r *Registry) cloneDiskGeneration(ctx context.Context, q GenerationCloneRequest, actor uint32, binding cloneSourceBinding) (c GenerationClone, resultErr error) {
	// Each phase sets its step before acting, so any refusal names the phase it
	// stopped in. A step named further in, such as source-storage, keeps precedence.
	step := cloneStepRequest
	defer func() { resultErr = failedAt(step, resultErr) }()
	if err := validateGenerationCloneRequest(q); err != nil {
		return c, err
	}
	step = cloneStepOperation
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// The non-hexadecimal prefix cannot collide with a portable restore request.
	finish, err := r.beginPortableRestoreOperation(ctx, portableRestoreKey{actor, "generation-clone:" + q.RequestID}, false, stop)
	if err != nil {
		return c, err
	}
	defer finish()
	ctx, cancel := context.WithTimeout(ctx, diskPrepareTimeout+4*launchTimeout)
	defer cancel()
	defer func() {
		if resultErr == nil || c.ID == "" || c.Stage == "ready" {
			return
		}
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		current, err := r.generationClone(cleanup, c.ID)
		if err != nil {
			resultErr = errors.Join(resultErr, err)
			return
		}
		current.ErrorCode, current.UpdatedAt = "generation-clone-incomplete", time.Now().UTC()
		resultErr = errors.Join(resultErr, r.saveGenerationClone(cleanup, current))
		c = current
	}()
	c, err = r.prepareGenerationClone(ctx, q, actor, binding)
	if err != nil {
		return c, err
	}
	advance := func(stage string) error {
		changed := c.Stage != stage
		c.Stage, c.ErrorCode, c.UpdatedAt = stage, "", time.Now().UTC()
		if err := r.saveGenerationClone(ctx, c); err != nil {
			return err
		}
		if changed {
			r.logStage(ctx, "generation clone", stage, slog.String("clone_id", c.ID), slog.String("machine_id", c.Machine.ID), slog.String("generation_id", c.Source.ID), slog.String("request_id", c.Request.RequestID))
		}
		return nil
	}
	if c.Stage == "identity-preparing" && c.FirstAttemptID == "" {
		r.logStage(ctx, "generation clone", c.Stage, slog.String("clone_id", c.ID), slog.String("machine_id", c.Machine.ID), slog.String("generation_id", c.Source.ID), slog.String("request_id", c.Request.RequestID))
	}
	if c.Stage == "identity-preparing" {
		step = cloneStepFirstBoot
		first, err := r.startIsolatedBoot(ctx, c.Machine, actor, c.ID, "first")
		if err != nil {
			return c, err
		}
		if c.FirstAttemptID != "" && c.FirstAttemptID != first.ID {
			return c, ErrGenerationClone
		}
		c.FirstAttemptID = first.ID
		if err := advance(c.Stage); err != nil {
			return c, err
		}
		step = cloneStepIdentity
		m, v := cloneIdentitySource(c)
		prepared, err := r.prepareCopiedIdentity(ctx, c.ID, c.RecipeSHA256, m, v, first)
		if err != nil {
			return c, err
		}
		c.Preparation = &prepared
		if err := advance("identity-reboot"); err != nil {
			return c, err
		}
	}
	if c.Stage == "identity-reboot" {
		step = cloneStepIdentityReboot
		if err := r.stopIsolatedBoot(ctx, c.Machine.ID, actor, c.FirstAttemptID); err != nil {
			return c, err
		}
		if err := advance("activating"); err != nil {
			return c, err
		}
	}
	if c.Stage == "activating" {
		step = cloneStepSecondBoot
		second, err := r.startIsolatedBoot(ctx, c.Machine, actor, c.ID, "second")
		if err != nil {
			return c, err
		}
		if second.ID == c.FirstAttemptID || second.Process.GuestBootID == c.Preparation.Binding.GuestBootID || c.SecondAttemptID != "" && c.SecondAttemptID != second.ID {
			return c, ErrGenerationClone
		}
		c.SecondAttemptID = second.ID
		if err := advance(c.Stage); err != nil {
			return c, err
		}
		if err := r.activateGuestBoot(ctx, second); err != nil {
			return c, err
		}
		step = cloneStepStorageCheck
		identity, err := scanInstanceIdentity(r.db.QueryRowContext(ctx, "SELECT machine_id,root_id,guest_machine_id,ed25519_digest,record FROM guest_instance_identities WHERE machine_id=?", c.Machine.ID))
		if err != nil {
			return c, err
		}
		c.Identity = &identity
		checked, err := r.checkCopiedGuestStorage(ctx, c.Layout, identity, second)
		if err != nil {
			return c, err
		}
		c.StorageCheck = &checked
		if err := advance("stopping"); err != nil {
			return c, err
		}
	}
	if c.Stage == "stopping" {
		step = cloneStepStop
		if err := r.stopIsolatedBoot(ctx, c.Machine.ID, actor, c.SecondAttemptID); err != nil {
			return c, err
		}
		if err := advance("ready"); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (r *Registry) cancelGenerationCloneOperation(ctx context.Context, machine string) (func(), error) {
	c, err := r.cloneForMachine(ctx, machine)
	if err != nil {
		return nil, err
	}
	if c == nil || c.Stage == "ready" {
		return func() {}, nil
	}
	return r.beginPortableRestoreOperation(ctx, portableRestoreKey{c.ActorUID, "generation-clone:" + c.Request.RequestID}, true, nil)
}
