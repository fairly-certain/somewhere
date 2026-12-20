package machined

import (
	"context"
	"errors"
	"net"
)

// Admission and sealing share the lifecycle lock. Native connection waits and
// commands run outside it. The reservation includes an opening connection.
func (r *Registry) reserveGuestControl(ctx context.Context, id string, credentials bool) (Machine, LaunchAttempt, error) {
	return r.reserveGuestControlForAttempt(ctx, id, credentials, "")
}

func (r *Registry) reserveGuestControlForAttempt(ctx context.Context, id string, credentials bool, expectedAttemptID string) (Machine, LaunchAttempt, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return machine, LaunchAttempt{}, err
	}
	if credentials && machine.Spec.Purpose != "" && machine.Spec.Purpose != PortableRestorePurpose && machine.Spec.Purpose != GenerationClonePurpose {
		return machine, LaunchAttempt{}, ErrCredentialTarget
	}
	if machine.Spec.Purpose == BaseBuilderPurpose {
		builder, err := r.builderStorageForMachine(ctx, id)
		if err != nil {
			return machine, LaunchAttempt{}, err
		}
		if builder != nil && builder.Request.Profile == ReusableBuilderProfile {
			return machine, LaunchAttempt{}, ErrPublicBuild
		}
	}
	if err := r.builderSealBusy(ctx, id); err != nil {
		return machine, LaunchAttempt{}, err
	}
	attempts, err := r.activeLaunchesForMachine(ctx, id)
	if err != nil {
		return machine, LaunchAttempt{}, err
	}
	for _, attempt := range attempts {
		if attempt.MachineID != id || launchTerminal(attempt.Stage) {
			continue
		}
		if expectedAttemptID != "" && attempt.ID != expectedAttemptID {
			return machine, attempt, ErrLaunchChanged
		}
		if attempt.Stage != "running" || attempt.Desired != "running" || attempt.Process.InvocationID == "" || attempt.Process.GuestBootID == "" {
			return machine, attempt, ErrGuestUnavailable
		}
		if r.guestStreams == nil {
			r.guestStreams = make(map[string]uint32)
		}
		r.guestStreams[id]++
		return machine, attempt, nil
	}
	return machine, LaunchAttempt{}, ErrGuestUnavailable
}

func (r *Registry) openGuestControl(ctx context.Context, id string, credentials bool, expectedAttemptID string) (net.Conn, string, string, error) {
	machine, attempt, err := r.reserveGuestControlForAttempt(ctx, id, credentials, expectedAttemptID)
	if err != nil {
		return nil, "", "", err
	}
	connection, err := r.launcher.OpenControl(ctx, attempt)
	if err != nil {
		r.releaseGuestControl(id)
		return nil, "", "", errors.Join(ErrGuestUnavailable, err)
	}
	return &admittedGuestConnection{Conn: connection, registry: r, machineID: id}, attempt.Process.GuestBootID, machine.GuestUser, nil
}
