package machined

import (
	"context"
	"database/sql"
	"errors"
)

// Stage journals own recovery. This receipt adds the original native stop
// policy to the retained terminal acknowledgement, without duplicating it.
type MachineDestructionReceipt struct {
	Retirement MachineRetirement `json:"retirement" yaml:"retirement"`
	Force      bool              `json:"force" yaml:"force"`
}

const machineDestructionTimeout = launchTimeout + fileCleanupTimeout + networkCleanupTimeout + storageCleanupTimeout + 2*accountCleanupTimeout

func (r *Registry) destructionReceipt(ctx context.Context, retired MachineRetirement, machine, request string, actor uint32, force bool) (MachineDestructionReceipt, error) {
	var receipt MachineDestructionReceipt
	if retired.Machine.ID != machine || retired.RequestID != request || retired.ActorUID != actor {
		return receipt, ErrMachineDestruction
	}
	process, err := scanProcessRetirement(r.db.QueryRowContext(ctx, "SELECT "+processRetirementColumns+" FROM machine_process_retirements WHERE reservation_id=?", retired.ReservationID))
	if err != nil || process.MachineID != machine || process.ActorUID != actor || process.RequestID != request || process.Force != force || process.Stage != "inactive" || process.ErrorCode != "" {
		return receipt, errors.Join(ErrMachineDestruction, err)
	}
	return MachineDestructionReceipt{Retirement: retired, Force: process.Force}, nil
}

// DestroyMachine resumes the existing cleanup owners with one stable request.
// The destruction lock also excludes direct terminal publication between stages:
// no completed replay can inspect numeric IDs released to a replacement owner.
// Slow native work never holds the lifecycle admission lock across the chain.
func (r *Registry) DestroyMachine(ctx context.Context, machine, request string, actor uint32, force bool) (MachineDestructionReceipt, error) {
	var receipt MachineDestructionReceipt
	if !importIDPattern.MatchString(machine) || !importIDPattern.MatchString(request) {
		return receipt, ErrMachineDestruction
	}
	if err := r.retireCapturesForDestruction(ctx, machine, request); err != nil {
		return receipt, err
	}
	r.destructionMu.Lock()
	defer r.destructionMu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, machineDestructionTimeout)
	defer cancel()
	retired, err := scanMachineRetirement(r.db.QueryRowContext(ctx, "SELECT "+machineRetirementColumns+" FROM machine_retirements WHERE actor_uid=? AND request_id=?", actor, request))
	if err == nil {
		return r.destructionReceipt(ctx, retired, machine, request, actor, force)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return receipt, err
	}
	terminal, err := r.machineRetired(ctx, machine)
	if err != nil || terminal {
		return receipt, errors.Join(ErrMachineDestruction, err)
	}
	held, err := r.ReserveMachineDestruction(ctx, machine, request, actor)
	if err != nil || held.Stage != "held" {
		return receipt, errors.Join(ErrMachineDestruction, err)
	}
	process, err := r.retireMachineProcessesLocked(ctx, held.ID, request, actor, force)
	if err != nil {
		return receipt, err
	}
	files, err := r.cleanupMachineFilesLocked(ctx, process.ID, request, actor)
	if err != nil {
		return receipt, err
	}
	network, err := r.cleanupMachineNetworkLocked(ctx, files.ID, request, actor, true)
	if err != nil {
		return receipt, err
	}
	storage, err := r.cleanupMachineStorageLocked(ctx, network.ID, request, actor, true)
	if err != nil {
		return receipt, err
	}
	account, err := r.cleanupMachineAccountLocked(ctx, storage.ID, request, actor, true)
	if err != nil {
		return receipt, err
	}
	retired, err = r.retireMachineLocked(ctx, account.ID, request, actor, true)
	if err != nil {
		return receipt, err
	}
	return r.destructionReceipt(ctx, retired, machine, request, actor, force)
}

// retireCapturesForDestruction retires every finished capture of machine before
// its destruction. A capture's snapshots are snapshots of the machine's own
// volumes, so a capture cannot outlive its machine, and the backing check
// refuses to hand a live generation to storage cleanup. Each retirement's
// request is derived from the destruction's, so a retried destruction resumes
// the same retirements, and a capture already retiring resumes its own. A
// capture that a standing machine was cloned from is refused, and with it the
// destruction. It runs before the destruction lock: a retirement takes the
// storage lock, which the destruction's own stages take under it.
func (r *Registry) retireCapturesForDestruction(ctx context.Context, machine, request string) error {
	rows, err := r.db.QueryContext(ctx, "SELECT "+captureColumns+" FROM machine_captures WHERE machine_id=? AND stage IN ('ready','retiring') ORDER BY rowid", machine)
	if err != nil {
		return err
	}
	var captures []MachineCapture
	for rows.Next() {
		c, err := scanCapture(rows)
		if err != nil {
			_ = rows.Close()
			return err
		}
		captures = append(captures, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	for _, c := range captures {
		retire := derivedRequestID("destroy", c.ID+request)
		if c.Stage == "retiring" {
			retire = c.RetireRequestID
		}
		if _, err := r.RetireCapture(ctx, c.ID, CaptureRetireRequest{RequestID: retire}, c.ActorUID); err != nil {
			return errors.Join(ErrMachineDestruction, err)
		}
	}
	return nil
}
