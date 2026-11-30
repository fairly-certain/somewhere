package machined

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"time"
)

func (r *Registry) checkCancelledRestoreAllocations(ctx context.Context, p PortableRestore) error {
	if p.Machine == nil {
		return nil
	}
	root, err := r.rootDisk(ctx, p.Machine.ID)
	if err != nil {
		return err
	}
	if root != nil && (root.ActorUID != p.ActorUID || root.CapacityBytes != p.Archive.Manifest.Volumes[0].Bytes || root.GenerationID != "" || len(p.Volumes) > 0 && root.ID != p.Volumes[0].DestinationID) {
		return ErrRestoreCancellation
	}
	data, err := r.dataVolumes(ctx, p.Machine.ID)
	if err != nil {
		return err
	}
	for _, v := range data {
		found := false
		for i, plan := range p.Volumes {
			if i == 0 || plan.DestinationID != v.ID {
				continue
			}
			found = root != nil && root.Stage == "ready" && v.StoreID == root.StoreID && v.ActorUID == p.ActorUID && v.RequestID == v.ID && v.CapacityBytes == p.sourceVolumes()[i].Bytes && v.Key == p.Archive.Manifest.Storage.Attachments[i].Key
		}
		if !found {
			return ErrRestoreCancellation
		}
	}
	return nil
}

func (r *Registry) machineRestoreCancellation(ctx context.Context, machine string) (*PortableRestoreCancellation, error) {
	var restore string
	err := r.db.QueryRowContext(ctx, "SELECT restore_id FROM portable_restore_cancellations WHERE machine_id=?", machine).Scan(&restore)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return r.restoreCancellation(ctx, restore)
}

func (r *Registry) restoreMachineCancellationBusy(ctx context.Context, machine string) error {
	c, err := r.machineRestoreCancellation(ctx, machine)
	if err != nil {
		return err
	}
	if c != nil {
		return ErrRestoreCancellation
	}
	return nil
}

func (r *Registry) restorationDestructionPermit(ctx context.Context, machine, request string, actor uint32) (*PortableRestoreCancellation, error) {
	c, err := r.machineRestoreCancellation(ctx, machine)
	if err != nil || c == nil {
		return c, err
	}
	if c.Stage != "destroying" || c.RequestID != request || c.ActorUID != actor {
		return nil, ErrRestoreCancellation
	}
	p, err := c.restore()
	if err != nil || p.Machine == nil || p.Machine.ID != machine {
		return nil, errors.Join(ErrRestoreCancellation, err)
	}
	if err := r.checkPortableRelation(ctx, p); err != nil {
		return nil, err
	}
	if err := r.checkCancelledRestoreAllocations(ctx, p); err != nil {
		return nil, err
	}
	return c, nil
}

func bindCancellationDestruction(ctx context.Context, tx *sql.Tx, c *PortableRestoreCancellation, held MachineDestructionReservation) error {
	if c == nil {
		return nil
	}
	p, err := c.restore()
	if err != nil || p.Machine == nil || *p.Machine != held.Machine || held.ActorUID != c.ActorUID || held.RequestID != c.RequestID || c.ReservationID != "" && c.ReservationID != held.ID {
		return ErrRestoreCancellation
	}
	c.ReservationID, c.UpdatedAt = held.ID, time.Now().UTC()
	raw, err := json.Marshal(c)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE portable_restore_cancellations SET reservation_id=?,record=? WHERE id=? AND stage='destroying' AND reservation_id IS NULL AND restore_sha256=?", held.ID, raw, c.ID, c.SourceSHA256)
	return diskJournalResult(result, err)
}

func (r *Registry) cancelledRestoreStorageOwner(ctx context.Context, machine Machine) (string, error) {
	c, err := r.machineRestoreCancellation(ctx, machine.ID)
	if err != nil || c == nil {
		return "", err
	}
	if c.Stage != "destroying" || c.ReservationID == "" {
		return "", ErrRestoreCancellation
	}
	held, err := scanDestructionReservation(r.db.QueryRowContext(ctx, "SELECT "+destructionColumns+" FROM machine_destruction_reservations WHERE id=?", c.ReservationID))
	if err != nil || held.Stage != "held" || held.Machine != machine || held.ActorUID != c.ActorUID || held.RequestID != c.RequestID {
		return "", errors.Join(ErrRestoreCancellation, err)
	}
	p, err := c.restore()
	if err != nil || p.Machine == nil || !reflect.DeepEqual(*p.Machine, machine) {
		return "", ErrRestoreCancellation
	}
	if err := r.checkPortableRelation(ctx, p); err != nil {
		return "", err
	}
	return c.RestoreID, nil
}

func (r *Registry) cancelledRestoreStartingAttempt(ctx context.Context, a LaunchAttempt) bool {
	c, err := r.machineRestoreCancellation(ctx, a.MachineID)
	if err != nil || c == nil || c.Stage != "destroying" {
		return false
	}
	p, err := c.restore()
	if err != nil || p.Machine == nil || p.Root == nil || !p.copiedAllVolumes() {
		return false
	}
	return a.Mode == portableRestoreMode && a.Stage == "starting" && a.Desired == "running" && a.ActorUID == c.ActorUID && a.Plan.Spec == p.Machine.Spec && a.Plan.Root == *p.Root && a.Plan.Network == nil && layoutDigest(a.Plan.StorageLayout) == layoutDigest(p.Layout) && (a.RequestID == portableBootRequest(p.ID, "first") || a.RequestID == portableBootRequest(p.ID, "second"))
}

func (r *Registry) cancelledDestructionStage(ctx context.Context, held MachineDestructionReservation, request string, actor uint32) error {
	c, err := r.machineRestoreCancellation(ctx, held.Machine.ID)
	if err != nil || c == nil {
		return err
	}
	if c.ReservationID != held.ID || c.ActorUID != actor || c.RequestID != request || c.Stage != "destroying" {
		return ErrRestoreCancellation
	}
	return nil
}
