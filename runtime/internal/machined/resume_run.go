package machined

import (
	"context"
	"errors"
	"time"
)

func (r *Registry) checkResumeDisk(ctx context.Context, suspended MachineSuspension) error {
	r.storageMu.Lock()
	defer r.storageMu.Unlock()
	root, err := r.rootDisk(ctx, suspended.Machine.ID)
	if err != nil {
		return errors.Join(ErrResume, err)
	}
	if root == nil || *root != suspended.Source.Plan.Root || !generationMatchesLaunch(*suspended.Generation, suspended.Source.Plan) {
		return errors.Join(ErrResume, errors.New("the machine's root disk no longer matches the saved generation"))
	}
	if err := r.validateRootStorageLayout(ctx, suspended.Machine, *root); err != nil {
		return err
	}
	store, err := r.storageRecord(ctx)
	if err != nil {
		return errors.Join(ErrResume, err)
	}
	if store == nil || store.Stage != "ready" {
		return errors.Join(ErrResume, errors.New("the storage pool is not ready"))
	}
	if _, err := r.inspectRootLineage(ctx, suspended.Machine, *store, *root); err != nil {
		return err
	}
	if err := r.reviewSelectedStorage(ctx, *root, suspended.Source.Plan.StorageLayout); err != nil {
		return err
	}
	if suspended.Generation.Disks != nil {
		return r.diskHost.VerifyStorageGeneration(ctx, *store, *suspended.Generation.Disks)
	}
	return r.diskHost.VerifyCheckpointRoot(ctx, *store, suspended.Generation.Checkpoint)
}

// ResumeMachine grants one saved execution lineage to one fresh VMM. Once the
// durable execution authority exists, retries only reattach that same process.
func (r *Registry) ResumeMachine(ctx context.Context, machine, request string, actor uint32) (MachineResume, error) {
	ctx, cancel := context.WithTimeout(ctx, suspensionTimeout)
	defer cancel()
	finish, err := r.beginMachineState(ctx, machine)
	if err != nil {
		return MachineResume{}, err
	}
	defer finish()
	item, err := r.reserveResume(ctx, machine, request, actor)
	if err != nil || item.Stage == "ready" {
		return item, err
	}
	if err := r.destructionBusy(ctx, machine); err != nil {
		return item, err
	}
	// fail keeps the refusal: the record and the reply name the step that
	// refused and its cause, so an operator need not guess between checks.
	fail := func(step string, cause error) (MachineResume, error) {
		refusal := stepRefusal{step: step, cause: cause}
		item.ErrorCode, item.ErrorDetail, item.UpdatedAt = "machine-resume-incomplete", refusalDetail(refusal), time.Now().UTC()
		cleanup, finish := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer finish()
		return item, errors.Join(ErrResume, refusal, r.persistResume(cleanup, item, nil, false, false))
	}
	if err := r.suspensionBusy(ctx, machine, item.GenerationID); err != nil {
		return fail("another suspension holds the machine", err)
	}
	suspended, err := r.resumeGeneration(ctx, item.GenerationID)
	if err != nil {
		return fail("read the saved generation", err)
	}
	generation := *suspended.Generation
	attempt, err := r.launchAttempt(ctx, item.AttemptID)
	if err != nil {
		return fail("read the resume launch attempt", err)
	}
	if launchTerminal(attempt.Stage) {
		return fail("the wake's launch attempt "+attempt.ID+" is "+attempt.Stage+"; request the wake again with a new request id", ErrResume)
	}
	if attempt.ResumeGenerationID != item.GenerationID || attempt.MachineID != machine || attempt.RequestID != request || attempt.ActorUID != actor || attempt.Mode != machineMode || !generationMatchesLaunch(generation, attempt.Plan) {
		return fail("the resume launch attempt does not match the saved generation", ErrResume)
	}
	advance := func(stage string, launch *LaunchAttempt, grant, release bool) error {
		next := item
		next.Stage, next.ErrorCode, next.ErrorDetail, next.UpdatedAt = stage, "", "", time.Now().UTC()
		if launch != nil {
			launch.UpdatedAt = next.UpdatedAt
		}
		if err := r.persistResume(ctx, next, launch, grant, release); err != nil {
			return err
		}
		item = next
		return nil
	}
	if item.Stage == "planned" {
		if err := r.checkResumeDisk(ctx, suspended); err != nil {
			return fail("check the retained disk", err)
		}
		reservations, err := r.captureReservations(ctx)
		if err != nil {
			return fail("capture launch reservations", err)
		}
		if err := r.restorer.Preflight(ctx, suspended.Source, generation, attempt, reservations); err != nil {
			return fail("preflight", err)
		}
		if err := r.launcher.Prepare(ctx, attempt); err != nil {
			return fail("prepare the launch", err)
		}
		files, err := r.restorer.PrepareFiles(ctx, generation, attempt)
		if err != nil {
			return fail("prepare the resume files", err)
		}
		if err := validateResumeFiles(files, generation, attempt.ID); err != nil {
			return fail("validate the resume files", err)
		}
		item.Files = &files
		attempt.Stage = "prepared"
		if err := advance("prepared", &attempt, false, false); err != nil {
			return fail("record the prepared stage", err)
		}
	}
	if item.Files == nil || validateResumeFiles(*item.Files, generation, attempt.ID) != nil {
		return fail("the prepared resume files no longer match the saved generation", ErrResume)
	}
	if item.Stage == "prepared" {
		attempt.Stage = "starting"
		if err := advance("activating", &attempt, false, false); err != nil {
			return fail("record the activating stage", err)
		}
	}
	if item.Stage == "activating" {
		started := false
		for {
			observation, err := r.restorer.Inspect(ctx, attempt)
			if err != nil {
				return fail("inspect the VMM", err)
			}
			switch observation.State {
			case "Not started":
				attempt.Process = observation.Process
				attempt.Process.GuestBootID = generation.Artifacts.Compatibility.GuestBootID
				attempt.Process.GuestProtocol = generation.Artifacts.Compatibility.GuestProtocol
				if attempt.Process.PID == 0 || !importIDPattern.MatchString(attempt.Process.InvocationID) {
					return fail("the VMM reported no process identity", ErrResume)
				}
				if err := advance("loading", &attempt, false, false); err != nil {
					return fail("record the loading stage", err)
				}
			case "inactive":
				if started {
					return fail("the VMM stopped after activation", ErrResume)
				}
				// Native activation itself retains an exclusive, durable one-shot marker.
				// A lost initial reply can only start or reattach this same attempt.
				started = true
				if err := r.launcher.Start(ctx, attempt); err != nil {
					return fail("start the VMM", err)
				}
			case "pending":
			default:
				return fail("the VMM reported an unexpected state", ErrResume)
			}
			if item.Stage == "loading" {
				break
			}
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return fail("wait for the VMM", ctx.Err())
			case <-timer.C:
			}
		}
	}
	if item.Stage == "loading" {
		if err := r.checkResumeDisk(ctx, suspended); err != nil {
			return fail("check the retained disk before loading", err)
		}
		if err := r.restorer.LoadPaused(ctx, generation, attempt, *item.Files); err != nil {
			return fail("load the saved state", err)
		}
		if err := advance("loaded", nil, false, false); err != nil {
			return fail("record the loaded stage", err)
		}
	}
	if item.Stage == "loaded" {
		if err := r.checkResumeDisk(ctx, suspended); err != nil {
			return fail("check the retained disk before running", err)
		}
		observation, err := r.restorer.Inspect(ctx, attempt)
		if err != nil || observation.State != "Paused" || observation.Process.PID != attempt.Process.PID || observation.Process.InvocationID != attempt.Process.InvocationID {
			return fail("the loaded VMM is not paused", errors.Join(ErrResume, err))
		}
		if err := advance("executing", &attempt, true, false); err != nil {
			return fail("record the execution grant", err)
		}
	}
	if item.Stage != "executing" {
		return fail("the resume is not executing", ErrResume)
	}
	if err := r.verifyResumeAuthority(ctx, item, attempt); err != nil {
		return fail("verify the execution grant", err)
	}
	if err := r.restorer.Run(ctx, attempt); err != nil {
		return fail("run the restored VMM", err)
	}
	running, err := r.waitLaunch(ctx, attempt, "running")
	if err != nil || running.Stage != "running" || !running.Process.ControlReady || running.Process.GuestBootID != generation.Artifacts.Compatibility.GuestBootID || running.Process.PID != attempt.Process.PID || running.Process.InvocationID != attempt.Process.InvocationID {
		return fail("the restored VMM did not become ready", errors.Join(ErrResume, err))
	}
	clock, err := r.restorer.SyncClock(ctx, running)
	if err != nil || validateResumeClock(clock, attempt.ID) != nil || clock.GuestBootID != running.Process.GuestBootID {
		return fail("synchronise the guest clock", errors.Join(ErrResume, err))
	}
	item.Clock = &clock
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	current, err := r.launchAttempt(ctx, attempt.ID)
	if err != nil || current.Stage != "running" || current.Desired != "running" || current.Process.PID != running.Process.PID || current.Process.InvocationID != running.Process.InvocationID {
		return fail("the running launch changed", errors.Join(ErrResume, err))
	}
	item.Result = &current
	if err := advance("ready", &current, false, true); err != nil {
		item.Result = nil
		return fail("record the ready stage", err)
	}
	return item, nil
}
