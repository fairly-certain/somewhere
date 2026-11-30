package machined

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// machineStopStep is one step of a machine stop. Every stop refusal names one.
type machineStopStep int

const (
	stopStepRecords machineStopStep = iota
	stopStepOperation
	stopStepSuspension
	stopStepWake
	stopStepPreparation
	stopStepStop
	stopStepWait
)

var machineStopStepNames = [...]string{
	stopStepRecords:     "records",
	stopStepOperation:   "operation",
	stopStepSuspension:  "suspension",
	stopStepWake:        "wake",
	stopStepPreparation: "preparation",
	stopStepStop:        "stop",
	stopStepWait:        "wait",
}

func (s machineStopStep) String() string {
	if int(s) < len(machineStopStepNames) && machineStopStepNames[s] != "" {
		return machineStopStepNames[s]
	}
	return "unknown"
}
func (machineStopStep) runtimeStep() {}

// tryMachineState claims the machine's state work without waiting. It returns
// nil while another runtime operation owns the machine.
func (r *Registry) tryMachineState(machine string) func() {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if r.stateWork[machine] != nil {
		return nil
	}
	owner := make(chan struct{})
	if r.stateWork == nil {
		r.stateWork = map[string]chan struct{}{}
	}
	r.stateWork[machine] = owner
	return func() {
		r.stateMu.Lock()
		defer r.stateMu.Unlock()
		delete(r.stateWork, machine)
		close(owner)
	}
}

// heldSuspension returns the saved generation that holds the machine, if any.
func (r *Registry) heldSuspension(ctx context.Context, machine string) (string, error) {
	var generation string
	err := r.db.QueryRowContext(ctx, "SELECT suspension_id FROM machine_suspension_allocations WHERE machine_id=? AND state='held'", machine).Scan(&generation)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return generation, err
}

// claimReleasableMachine refuses while an operation owns the machine. A
// builder that a failed or abandoned operation left behind has no owner and
// may be released; a portable restore or generation clone has its own cancel.
func (r *Registry) claimReleasableMachine(ctx context.Context, machine string, attempt LaunchAttempt) (func(), error) {
	finish := r.tryMachineState(machine)
	if finish == nil {
		return nil, fmt.Errorf("%w: a runtime operation owns machine %s and its %s launch %s; cancel or finish that operation instead", ErrLaunchConflict, machine, attempt.Mode, attempt.ID)
	}
	if err := r.portableRestoreBusy(ctx, machine); err != nil {
		finish()
		return nil, fmt.Errorf("%w: launch %s belongs to an unfinished portable restore; stop that restore instead: %w", ErrLaunchConflict, attempt.ID, err)
	}
	if err := r.generationCloneBusy(ctx, machine); err != nil {
		finish()
		return nil, fmt.Errorf("%w: launch %s belongs to an unfinished generation clone: %w", ErrLaunchConflict, attempt.ID, err)
	}
	return finish, nil
}

// releasePlannedWake stops a suspended machine's incomplete wake before it
// started a VMM. The machine stays suspended and a later wake reserves afresh.
func (r *Registry) releasePlannedWake(ctx context.Context, wake LaunchAttempt, generation string, actor uint32) (LaunchAttempt, error) {
	finish, err := r.claimReleasableMachine(ctx, wake.MachineID, wake)
	if err != nil {
		return LaunchAttempt{}, failedAt(stopStepOperation, err)
	}
	defer finish()
	r.launchMu.Lock()
	defer r.launchMu.Unlock()
	attempt, err := r.launchAttempt(ctx, wake.ID)
	if err != nil {
		return LaunchAttempt{}, failedAt(stopStepRecords, err)
	}
	resume, err := scanResume(r.db.QueryRowContext(ctx, "SELECT "+resumeColumns+" FROM machine_resumes WHERE attempt_id=?", attempt.ID))
	if err != nil {
		return attempt, failedAt(stopStepWake, fmt.Errorf("%w: cannot read the wake that owns launch %s: %w", ErrResume, attempt.ID, err))
	}
	if attempt.ResumeGenerationID != generation || resume.GenerationID != generation || !releasableWake(resume, attempt) {
		return attempt, failedAt(stopStepWake, fmt.Errorf("%w: wake %s of generation %s is at stage %s with launch %s at stage %s; only a planned or prepared wake can be released", ErrResume, resume.ID, generation, resume.Stage, attempt.ID, attempt.Stage))
	}
	observation, err := r.launcher.Observe(ctx, attempt)
	if err != nil || !observation.Inactive {
		cause := fmt.Errorf("%w: the unit of wake launch %s is active", ErrLaunchConflict, attempt.ID)
		if err != nil {
			cause = fmt.Errorf("%w: cannot observe the unit of wake launch %s: %w", ErrLaunchConflict, attempt.ID, err)
		}
		return attempt, failedAt(stopStepWake, cause)
	}
	attempt.Desired, attempt.Stage, attempt.ErrorCode, attempt.StopActorUID, attempt.UpdatedAt = "stopped", "stopped", "", actor, time.Now().UTC()
	if err := r.saveLaunch(ctx, attempt, false); err != nil {
		return attempt, failedAt(stopStepRecords, err)
	}
	return attempt, nil
}

// releasableWake is a wake that never reached its activation: its launch has
// no VMM yet, or a stop already released it.
func releasableWake(resume MachineResume, attempt LaunchAttempt) bool {
	if resume.Stage != "planned" && resume.Stage != "prepared" || resume.AttemptID != attempt.ID {
		return false
	}
	return attempt.Stage == "planned" || attempt.Stage == "prepared" || attempt.Stage == "stopped" && attempt.Desired == "stopped"
}

func suspendedRefusal(machine, generation string, live *LaunchAttempt) error {
	if live == nil {
		return fmt.Errorf("%w: machine %s is suspended as generation %s and is not running", ErrSuspension, machine, generation)
	}
	return fmt.Errorf("%w: machine %s is suspended as generation %s; its launch %s is at stage %s, past a wake that can be released", ErrSuspension, machine, generation, live.ID, live.Stage)
}
