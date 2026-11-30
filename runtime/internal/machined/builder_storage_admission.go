package machined

import (
	"context"
	"errors"
	"slices"
	"strings"
)

func (r *Registry) builderStorageBusy(ctx context.Context, machine string) error {
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil || b != nil && b.Stage != "ready" {
		return errors.Join(ErrBuilderStorage, err)
	}
	return nil
}

// Legacy sealing captures only a root checkpoint. A complete builder with
// data must wait for the complete preparation/capture owner, even if an
// administrator manually unmounts its data before invoking that old recipe.
func (r *Registry) builderStorageSealAdmission(ctx context.Context, machine string) error {
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil || b != nil && len(b.Filesystems) > 0 {
		return errors.Join(ErrBuilderSeal, err)
	}
	return nil
}

func (r *Registry) builderStorageAdmission(ctx context.Context, machine, request string, actor uint32) error {
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil || b == nil || b.ActorUID != actor || b.Layout == nil || len(b.Boots) == 0 || b.Stage != "initializing" && b.Stage != "verifying" {
		return errors.Join(ErrBuilderStorage, err)
	}
	last := b.Boots[len(b.Boots)-1]
	action := "initialize"
	if b.Stage == "verifying" {
		action = "verify"
	}
	if last.RequestID != request || builderStorageAction(last.Phase) != action || last.Receipt != nil {
		return ErrBuilderStorage
	}
	if err := r.preparationBusy(ctx, machine); err != nil {
		return err
	}
	head, err := r.StorageHead(ctx, machine)
	if err != nil || head.Layout == nil || layoutDigest(head.Layout) != layoutDigest(b.Layout) {
		return errors.Join(ErrBuilderStorage, err)
	}
	store, err := r.storageRecord(ctx)
	if err != nil || store == nil || store.ID != b.StoreID || store.Stage != "ready" {
		return errors.Join(ErrBuilderStorage, err)
	}
	return r.inspectSelectedStorage(ctx, *store, b.storage(), b.Data)
}

func (r *Registry) cancelBuilderStorageOperation(ctx context.Context, machine string) (func(), error) {
	b, err := r.builderStorageForMachine(ctx, machine)
	if err != nil {
		return nil, err
	}
	if b == nil || b.Stage == "ready" && b.Request.Profile != ReusableBuilderProfile {
		return func() {}, nil
	}
	return r.beginPortableRestoreOperation(ctx, builderStorageWorkKey(*b), true, nil)
}

func (r *Registry) builderStorageStartingAttempt(ctx context.Context, a LaunchAttempt) bool {
	b, err := r.builderStorageForMachine(ctx, a.MachineID)
	if err != nil || b == nil || b.Stage == "ready" || a.Stage != "starting" || a.Desired != "running" {
		return false
	}
	for _, boot := range b.Boots {
		if builderStorageLaunchMatches(*b, boot, a) {
			return true
		}
	}
	return false
}

// storageBootOnlyMasks are masked on a builder's storage boots alone. The
// image's first-boot initialiser creates the PostgreSQL cluster, which must
// wait until the data disk is mounted over the data directory; the build and
// data boots that follow run it there.
var storageBootOnlyMasks = []string{"sw-image-initialize.service"}

func builderStorageBootTokens(b BuilderStorage) []string {
	tokens := []string{"sw.builder_storage=" + b.ID, "sw.builder_layout_sha=" + layoutDigest(b.Layout)}
	for _, unit := range append(slices.Clone(builderStorageProfile.MaskedUnits), storageBootOnlyMasks...) {
		tokens = append(tokens, "systemd.mask="+unit)
	}
	return tokens
}

func builderBootArguments(plan LaunchReview) []string {
	source, ok := plan.BootConfig["boot-source"].(map[string]any)
	if !ok {
		return nil
	}
	args, ok := source["boot_args"].(string)
	if !ok {
		return nil
	}
	return strings.Fields(args)
}

func builderBootArgument(plan LaunchReview, prefix string) string {
	value := ""
	count := 0
	for _, token := range builderBootArguments(plan) {
		if strings.HasPrefix(token, prefix) {
			count++
			if count > 1 {
				return ""
			}
			value = strings.TrimPrefix(token, prefix)
		}
	}
	return value
}

// validBuilderStorageBootArguments checks the shape of a retained builder
// storage plan: its owner, its layout digest and one mask per unit. Which
// units the profile masks is fixed when the plan is built and checked again
// by the guest recipe against the profile of the runtime that runs it, so a
// profile change never invalidates a builder an earlier runtime launched.
func validBuilderStorageBootArguments(plan LaunchReview) bool {
	if !importIDPattern.MatchString(builderBootArgument(plan, "sw.builder_storage=")) || plan.StorageLayout == nil || builderBootArgument(plan, "sw.builder_layout_sha=") != layoutDigest(plan.StorageLayout) {
		return false
	}
	masked := map[string]bool{}
	for _, arg := range builderBootArguments(plan) {
		unit, ok := strings.CutPrefix(arg, "systemd.mask=")
		if !ok {
			continue
		}
		if unit == "" || masked[unit] {
			return false
		}
		masked[unit] = true
	}
	return len(masked) > 0
}

func (r *Registry) bindBuilderStorageBootArguments(ctx context.Context, machine Machine, plan *LaunchReview) error {
	if machine.Spec.Purpose != BaseBuilderPurpose {
		return nil
	}
	b, err := r.builderStorageForMachine(ctx, machine.ID)
	if err != nil {
		return err
	}
	if b == nil || b.Stage == "ready" && b.Request.Profile != ReusableBuilderProfile {
		return nil
	}
	if b.Layout == nil || layoutDigest(plan.StorageLayout) != layoutDigest(b.Layout) || b.Root == nil || plan.Root != *b.Root {
		return ErrBuilderStorage
	}
	source, ok := plan.BootConfig["boot-source"].(map[string]any)
	if !ok {
		return ErrBuilderStorage
	}
	args, ok := source["boot_args"].(string)
	if !ok {
		return ErrBuilderStorage
	}
	if b.Stage == "ready" {
		tokens := []string{"sw.builder_profile=" + ReusableBuilderProfile, "sw.builder_storage=" + b.ID, "sw.builder_layout_sha=" + layoutDigest(b.Layout)}
		for _, unit := range builderStorageProfile.MaskedUnits {
			if !strings.HasPrefix(unit, "postgresql") {
				tokens = append(tokens, "systemd.mask="+unit)
			}
		}
		source["boot_args"] = args + " " + strings.Join(tokens, " ")
		return nil
	}
	source["boot_args"] = args + " " + strings.Join(builderStorageBootTokens(*b), " ")
	if !validBuilderStorageBootArguments(*plan) {
		return ErrBuilderStorage
	}
	return nil
}
