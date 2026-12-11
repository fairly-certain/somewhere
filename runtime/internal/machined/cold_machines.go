package machined

import (
	"context"
	"errors"
	"fmt"
	"time"
)

var errColdNetworkEpoch = fmt.Errorf("%w: host boot changed; recover the owned network with sw-machined host runtime network init --apply before waking the machine", ErrNetworkUnavailable)

type MachineBootReceipt struct {
	Machine        Machine       `json:"machine" yaml:"machine"`
	Launch         LaunchAttempt `json:"launch" yaml:"launch"`
	AlreadyPresent bool          `json:"already_present" yaml:"already_present"`
}
type MachineStopReceipt struct {
	MachineID string         `json:"machine_id" yaml:"machine_id"`
	Launch    *LaunchAttempt `json:"launch,omitempty" yaml:"launch,omitempty"`
}
type coldPreparation struct {
	cancel context.CancelFunc
	done   chan struct{}
}

// CreateMachine pins the definition before reserving and preparing a cold boot.
// Neither definition nor launch retries allocate a second machine generation.
func (r *Registry) CreateMachine(ctx context.Context, request DefineMachineRequest, actor uint32) (MachineBootReceipt, error) {
	if request.Spec.Name == "host" || request.Spec.Name == "gateway" {
		return MachineBootReceipt{}, ErrNetworkRequest
	}
	defined, err := r.DefineMachine(ctx, request, actor)
	if err != nil {
		return MachineBootReceipt{}, err
	}
	launch, err := r.StartMachine(ctx, defined.Machine.ID, request.RequestID, actor)
	return MachineBootReceipt{Machine: defined.Machine, AlreadyPresent: defined.AlreadyPresent, Launch: launch}, err
}

// StartMachine journals preparation before account, volume or TAP effects. The
// physical activation still uses the canonical one-shot launch boundary.
func (r *Registry) StartMachine(ctx context.Context, id, requestID string, actor uint32) (LaunchAttempt, error) {
	if !importIDPattern.MatchString(requestID) {
		return LaunchAttempt{}, ErrLaunchConflict
	}
	ctx, cancel := context.WithTimeout(ctx, coldMachineTimeout)
	defer cancel()
	machine, err := r.Machine(ctx, id)
	if err != nil {
		return LaunchAttempt{}, err
	}
	for {
		attempt, flight, owner, err := r.reserveColdBoot(ctx, machine, requestID, actor)
		if err != nil {
			return attempt, err
		}
		if attempt.Stage != "preparing" {
			if attempt.Stage == "planned" || attempt.Stage == "prepared" {
				attempt, err = r.startMachine(ctx, id, requestID, actor, true, machineMode)
			} else if attempt.Stage == "starting" && attempt.Plan.Spec.GuestIdentity == 1 {
				attempt, err = r.waitLaunch(ctx, attempt, "running")
			}
			return readyColdLaunch(attempt, err)
		}
		if !owner {
			select {
			case <-flight.done:
				continue
			case <-ctx.Done():
				return attempt, ctx.Err()
			}
		}
		if err := r.runColdPreparation(ctx, machine, attempt, flight, actor); err != nil {
			return attempt, err
		}
	}
}

// reserveColdBoot owns the in-process worker map under the launch lock. Workers
// release that lock for image I/O, so other machines can stop independently.
func (r *Registry) reserveColdBoot(ctx context.Context, machine Machine, requestID string, actor uint32) (LaunchAttempt, *coldPreparation, bool, error) {
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	if _, err := r.launchStorageSelection(ctx, machine.ID); err != nil {
		return LaunchAttempt{}, nil, false, err
	}
	if err := r.machineBootBusy(ctx, machine.ID, ""); err != nil {
		return LaunchAttempt{}, nil, false, err
	}
	if err := r.rootCheckpointBusy(ctx, machine.ID); err != nil {
		return LaunchAttempt{}, nil, false, err
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		return LaunchAttempt{}, nil, false, err
	}
	var attempt LaunchAttempt
	for _, previous := range attempts {
		if previous.ActorUID == actor && previous.RequestID == requestID {
			if previous.MachineID != machine.ID || previous.Mode != machineMode || previous.Plan.Spec != machine.Spec {
				return LaunchAttempt{}, nil, false, ErrLaunchConflict
			}
			attempt = previous
			break
		}
	}
	if attempt.ID != "" && attempt.Stage != "preparing" {
		if attempt.Stage != "planned" && attempt.Stage != "prepared" {
			attempt, err = r.observeLaunch(ctx, attempt)
		}
		return attempt, nil, false, err
	}
	var reservations []LaunchAttempt
	for _, previous := range attempts {
		if previous.ID == attempt.ID || launchTerminal(previous.Stage) {
			continue
		}
		if previous.MachineID == machine.ID {
			if previous.Mode != machineMode || previous.Stage == "preparing" || previous.Stage == "planned" || previous.Stage == "prepared" {
				return LaunchAttempt{}, nil, false, ErrLaunchConflict
			}
			previous, err = r.observeLaunch(ctx, previous)
			return previous, nil, false, err
		}
		reservations = append(reservations, previous)
	}
	if attempt.ID != "" && attempt.Desired == "stopped" {
		return attempt, nil, false, ErrLaunchUnavailable
	}
	if flight := r.preparations[attempt.ID]; flight != nil {
		return attempt, flight, false, nil
	}
	networkBoot, err := r.coldHostSetup(ctx, machine)
	if err != nil {
		return LaunchAttempt{}, nil, false, err
	}
	bootID, err := r.admitLaunch(ctx, machine.Spec, reservations)
	if err != nil {
		return LaunchAttempt{}, nil, false, fmt.Errorf("%w: %w", ErrLaunchUnavailable, err)
	}
	if attempt.ID == "" {
		// Network inventory survives host reboots. Its ready stage can describe
		// a previous boot whose bridge and TAPs no longer exist.
		if networkBoot != bootID {
			return LaunchAttempt{}, nil, false, errColdNetworkEpoch
		}
		id, err := newResourceID()
		if err != nil {
			return LaunchAttempt{}, nil, false, err
		}
		now := time.Now().UTC()
		attempt = LaunchAttempt{ID: id, MachineID: machine.ID, RequestID: requestID, ActorUID: actor, Mode: machineMode, Stage: "preparing", Desired: "running", HostBootID: bootID, CreatedAt: now, UpdatedAt: now, Plan: LaunchReview{ReviewID: id, MachineID: machine.ID, Spec: machine.Spec}}
		if err := r.saveLaunch(ctx, attempt, true); err != nil {
			return LaunchAttempt{}, nil, false, err
		}
	} else if attempt.HostBootID != bootID {
		attempt.Stage = "failed"
		attempt, err = r.launchFailure(ctx, attempt, "host-reboot-during-preparation", ErrLaunchConflict)
		return attempt, nil, false, err
	}
	if r.preparations == nil {
		r.preparations = make(map[string]*coldPreparation)
	}
	flight := &coldPreparation{done: make(chan struct{})}
	r.preparations[attempt.ID] = flight
	return attempt, flight, true, nil
}

func (r *Registry) coldHostSetup(ctx context.Context, machine Machine) (string, error) {
	if machine.Spec.Name == "host" || machine.Spec.Name == "gateway" {
		return "", ErrNetworkRequest
	}
	store, err := r.storageRecord(ctx)
	if err != nil {
		return "", err
	}
	if store == nil || store.Stage != "ready" {
		return "", fmt.Errorf("%w: initialise the owned pool first", ErrStorageUnavailable)
	}
	inventory, err := r.NetworkInventory(ctx)
	if err != nil {
		return "", err
	}
	if inventory.Topology == nil || inventory.Topology.Stage != "topology-ready" || inventory.Service == nil || inventory.Firewall == nil || inventory.Resolver == nil {
		return "", fmt.Errorf("%w: initialise the shared network, firewall, DHCP/DNS and host DNS route first", ErrNetworkUnavailable)
	}
	return inventory.Topology.HostBootID, nil
}

func (r *Registry) runColdPreparation(ctx context.Context, machine Machine, attempt LaunchAttempt, flight *coldPreparation, actor uint32) error {
	work, cancel := context.WithCancel(ctx)
	r.launchMu.Lock()
	flight.cancel = cancel
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil || current.Desired == "stopped" {
		cancel()
	}
	r.launchMu.Unlock()
	defer func() {
		cancel()
		r.launchMu.Lock()
		delete(r.preparations, attempt.ID)
		close(flight.done)
		r.launchMu.Unlock()
	}()
	var plan LaunchReview
	if err == nil {
		plan, err = r.prepareColdInputs(work, machine, attempt.ID, actor)
	}
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer finish()
	current, readErr := r.launchAttempt(cleanup, attempt.ID)
	if readErr != nil {
		return errors.Join(err, readErr)
	}
	if current.Desired == "stopped" {
		current.Stage, current.ErrorCode = "stopped", ""
	} else if err != nil {
		current.ErrorCode = "preparation-incomplete"
	} else {
		current.Stage, current.Plan, current.ErrorCode = "planned", plan, ""
	}
	current.UpdatedAt = time.Now().UTC()
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrLaunchUnavailable, err)
	}
	return errors.Join(err, r.saveLaunch(cleanup, current, false))
}

func (r *Registry) prepareColdInputs(ctx context.Context, machine Machine, attemptID string, actor uint32) (LaunchReview, error) {
	r.networkMu.Lock()
	defer r.networkMu.Unlock()
	r.identityMu.Lock()
	defer r.identityMu.Unlock()
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	if err := ctx.Err(); err != nil {
		return LaunchReview{}, err
	}
	if _, err := r.coldHostSetup(ctx, machine); err != nil {
		return LaunchReview{}, err
	}
	if _, err := r.prepareHostIdentityLocked(ctx, machine.ID, actor); err != nil {
		return LaunchReview{}, err
	}
	if _, err := r.prepareRootDiskLocked(ctx, machine.ID, actor); err != nil {
		return LaunchReview{}, err
	}
	if _, err := r.prepareNetworkLeaseLocked(ctx, machine.ID, actor, ""); err != nil {
		return LaunchReview{}, err
	}
	plan, err := r.reviewLaunchLocked(ctx, machine.ID, attemptID)
	if err != nil {
		return LaunchReview{}, err
	}
	attachment, err := r.reviewLaunchNetwork(ctx, plan)
	if err != nil {
		return LaunchReview{}, err
	}
	bindLaunchNetwork(&plan, attachment)
	return plan, ctx.Err()
}

func readyColdLaunch(attempt LaunchAttempt, err error) (LaunchAttempt, error) {
	if err == nil && (attempt.Stage != "running" || attempt.Desired != "running" || !attempt.Process.ControlReady || attempt.Process.GuestBootID == "") {
		err = ErrLaunchUnavailable
	}
	return attempt, err
}

func (r *Registry) StopMachine(ctx context.Context, id string, force bool, actor uint32) (MachineStopReceipt, error) {
	ctx, cancel := context.WithTimeout(ctx, launchTimeout)
	defer cancel()
	receipt := MachineStopReceipt{MachineID: id}
	if _, err := r.Machine(ctx, id); err != nil {
		return receipt, failedAt(stopStepRecords, err)
	}
	r.launchMu.Lock()
	suspended, err := r.heldSuspension(ctx, id)
	if err != nil {
		r.launchMu.Unlock()
		return receipt, failedAt(stopStepRecords, err)
	}
	attempts, err := r.Launches(ctx)
	if err != nil {
		r.launchMu.Unlock()
		return receipt, failedAt(stopStepRecords, err)
	}
	var live *LaunchAttempt
	for _, attempt := range attempts {
		if attempt.MachineID == id && !launchTerminal(attempt.Stage) {
			live = &attempt
			break
		}
	}
	// A suspended machine is not running. Its only stoppable launch is a wake
	// that never activated, such as one left planned by a failed preflight.
	if suspended != "" {
		r.launchMu.Unlock()
		if live == nil || live.ResumeGenerationID != suspended || live.Stage != "planned" && live.Stage != "prepared" {
			return receipt, failedAt(stopStepSuspension, suspendedRefusal(id, suspended, live))
		}
		launch, err := r.releasePlannedWake(ctx, *live, suspended, actor)
		if launch.ID != "" {
			receipt.Launch = &launch
		}
		return receipt, err
	}
	var preparing *LaunchAttempt
	var flight *coldPreparation
	for _, attempt := range attempts {
		if attempt.MachineID != id || attempt.Stage != "preparing" {
			continue
		}
		attempt.Desired, attempt.StopActorUID, attempt.ForcedStop, attempt.UpdatedAt = "stopped", actor, attempt.ForcedStop || force, time.Now().UTC()
		flight = r.preparations[attempt.ID]
		if flight == nil {
			attempt.Stage = "stopped"
		}
		err = r.saveLaunch(ctx, attempt, false)
		preparing = &attempt
		break
	}
	r.launchMu.Unlock()
	if preparing != nil {
		receipt.Launch = preparing
		if err != nil {
			return receipt, failedAt(stopStepPreparation, err)
		}
		if flight != nil {
			r.launchMu.Lock()
			stop := flight.cancel
			r.launchMu.Unlock()
			if stop != nil {
				stop()
			}
			select {
			case <-flight.done:
			case <-ctx.Done():
				return receipt, failedAt(stopStepPreparation, fmt.Errorf("%w: preparation of launch %s has not drained", ErrLaunchUnavailable, preparing.ID))
			}
			r.launchMu.Lock()
			current, err := r.launchAttempt(ctx, preparing.ID)
			if err == nil && current.Stage == "preparing" && current.Desired == "stopped" {
				current.Stage, current.ErrorCode, current.UpdatedAt = "stopped", "", time.Now().UTC()
				err = r.saveLaunch(ctx, current, false)
			}
			r.launchMu.Unlock()
			receipt.Launch = &current
			return receipt, failedAt(stopStepPreparation, err)
		}
		return receipt, nil
	}
	// A builder that a failed or abandoned operation left running is released
	// here, once no operation owns its machine.
	release := live != nil && live.Mode == portableRestoreMode
	if release {
		finish, err := r.claimReleasableMachine(ctx, id, *live)
		if err != nil {
			return receipt, failedAt(stopStepOperation, err)
		}
		defer finish()
	}
	launch, err := r.scheduleMachineStop(ctx, id, force, actor, machineMode, release)
	if launch.ID != "" {
		receipt.Launch = &launch
	}
	if err != nil || launch.ID == "" || launchTerminal(launch.Stage) {
		return receipt, failedAt(stopStepStop, err)
	}
	launch, err = r.waitLaunch(ctx, launch, "stopped")
	if launch.ID != "" {
		receipt.Launch = &launch
	}
	return receipt, failedAt(stopStepWait, err)
}
