package machined

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

func (r *Registry) retainPublicDataRun(ctx context.Context, w *PublicData, a LaunchAttempt) error {
	w.Stage, w.UpdatedAt = "preparing", time.Now().UTC()
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, "UPDATE public_base_data SET stage=?,record=? WHERE id=? AND stage IN ('planned','preparing')", w.Stage, raw, w.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO public_base_data_runs(data_id,attempt_id,guest_boot_id,created_at) VALUES(?,?,?,?) ON CONFLICT(data_id,attempt_id) DO NOTHING", w.ID, a.ID, a.Process.GuestBootID, w.UpdatedAt.Format(time.RFC3339Nano)); err != nil {
		return err
	}
	var boot string
	if err := tx.QueryRowContext(ctx, "SELECT guest_boot_id FROM public_base_data_runs WHERE data_id=? AND attempt_id=?", w.ID, a.ID).Scan(&boot); err != nil || boot != a.Process.GuestBootID {
		return errors.Join(ErrPublicData, err)
	}
	return tx.Commit()
}

// The dedicated protocol owns these callbacks. They carry no caller-shaped
// guest operation. The final acknowledgement remains inside the work lease.
func (r *Registry) runPublicData(ctx context.Context, id string, actor uint32, stream net.Conn, password func(string) (string, error), phase func(string, string) error, complete func(PublicData) error) error {
	ctx, cancel := context.WithTimeout(ctx, publicBuildTimeout)
	defer cancel()
	w, err := r.publicData(ctx, id)
	if err != nil || w.ActorUID != actor {
		return errors.Join(ErrPublicData, err)
	}
	if w.Stage == "ready" {
		return complete(w)
	}
	build, err := r.publicBuild(ctx, w.BuildID)
	if err != nil {
		return err
	}
	ctx, finish, err := r.beginPublicBuildOperation(ctx, build)
	if err != nil {
		return err
	}
	defer finish()
	stopStream := context.AfterFunc(ctx, func() { _ = stream.Close() })
	defer stopStream()
	w, err = r.publicData(ctx, id)
	if err != nil {
		return err
	}
	if w.Stage == "ready" {
		return complete(w)
	}
	host, ok := r.launcher.(publicDataHost)
	if !ok {
		return ErrPublicData
	}
	if err := host.CheckPublicDataProcess(); err != nil {
		return err
	}
	approval, err := publicDataApproval(w, build)
	if err != nil {
		return err
	}
	review, err := baseinputs.InspectPublicDataInputs(approval, w.Review.CompanionSHA256)
	if err != nil || review != w.Review {
		return errors.Join(ErrPublicData, err)
	}
	r.storageMu.Lock()
	builder, err := r.reusableBuilderSource(ctx, build.Review.Target.MachineID, build.LayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return err
	}
	connection, attempt, err := r.openPublicBuildGuest(ctx, builder)
	if err != nil {
		return err
	}
	if err := r.retainPublicDataRun(ctx, &w, attempt); err != nil {
		_ = connection.Close()
		return err
	}
	envelope := basework.DataEnvelope{Schema: 1, DataID: w.ID, Approval: approval, Review: w.Review}
	started := time.Now()
	receipt, err := baseinputs.ExecutePublicData(ctx, connection, envelope, attempt.Process.GuestBootID, func() (string, error) { return password(attempt.Process.GuestBootID) }, func(value string) error { return phase(attempt.Process.GuestBootID, value) })
	if err != nil {
		return err
	}
	if err := r.publicDataExecutionBoot(ctx, w, build, receipt.GuestBootID); err != nil {
		return err
	}
	w.Stage, w.Result, w.UpdatedAt = "ready", &receipt, time.Now().UTC()
	if err := validatePublicData(w); err != nil {
		return err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return err
	}
	result, err := r.db.ExecContext(ctx, "UPDATE public_base_data SET stage=?,record=? WHERE id=? AND stage='preparing'", w.Stage, raw, w.ID)
	if err := diskJournalResult(result, err); err != nil {
		return err
	}
	slog.Info("public data guest execution completed", "data_id", w.ID, "build_id", w.BuildID, "attempt_id", attempt.ID, "duration", time.Since(started).Round(time.Second))
	return complete(w)
}
