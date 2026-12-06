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

	"github.com/fairly-certain/somewhere/runtime/internal/guestcontrol"
)

const (
	PortableRestorePurpose = "portable-restore"
	portableRestoreMode    = "portable-restore"
)

var ErrPortableRestore = errors.New("portable VM restoration requires inspection; retain the archive and destination and retry the same request")

//go:embed isolated_identity.py
var portableIdentityProgram string

type CopiedSourceMachine struct {
	SourceID      string `json:"source_id"`
	Name          string `json:"name"`
	Architecture  string `json:"architecture"`
	CPUs          uint32 `json:"cpus"`
	MemoryMiB     uint32 `json:"memory_mib"`
	GuestUser     string `json:"guest_user"`
	GuestProtocol int    `json:"guest_protocol"`
	KernelRelease string `json:"kernel_release"`
}

type CopiedSourceVolume struct {
	ID         string `json:"id"`
	Role       string `json:"role"`
	SourceGUID string `json:"source_guid"`
	Bytes      int64  `json:"bytes"`
}

type PortableIdentityPreparation struct {
	Binding       GuestActivationBinding `json:"binding"`
	RestoreID     string                 `json:"restore_id"`
	Source        CopiedSourceMachine    `json:"source"`
	SourceRoot    CopiedSourceVolume     `json:"source_root"`
	OldMachineID  string                 `json:"old_machine_id"`
	OldPublicKeys map[string]string      `json:"old_public_keys"`
}

func storagePurposeEligible(spec MachineSpec) bool {
	return spec.Purpose == "" || (spec.Purpose == PortableRestorePurpose || spec.Purpose == GenerationClonePurpose) && spec.GuestIdentity == 1
}

func portableRestoreError(err error) error { return errors.Join(ErrPortableRestore, err) }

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
	return ErrPortableRestore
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

func (r *Registry) prepareCopiedIdentity(ctx context.Context, id, recipe string, source CopiedSourceMachine, sourceRoot CopiedSourceVolume, attempt LaunchAttempt) (PortableIdentityPreparation, error) {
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
