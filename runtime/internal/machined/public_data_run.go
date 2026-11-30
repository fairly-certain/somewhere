package machined

import (
	"context"
	"errors"
	"time"
)

func (r *Registry) publicDataExecutionBoot(ctx context.Context, w PublicData, b PublicBuild, boot string) error {
	rows, err := r.db.QueryContext(ctx, "SELECT attempt_id,created_at FROM public_base_data_runs WHERE data_id=? AND guest_boot_id=?", w.ID, boot)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id, created string
		if err := rows.Scan(&id, &created); err != nil {
			_ = rows.Close()
			return err
		}
		when, err := time.Parse(time.RFC3339Nano, created)
		if err != nil || when.Before(w.CreatedAt) {
			_ = rows.Close()
			return ErrPublicData
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	if len(ids) == 0 {
		return ErrPublicData
	}
	for _, id := range ids {
		a, err := r.launchAttempt(ctx, id)
		if err != nil || a.MachineID != b.Review.Target.MachineID || a.Plan.Root.ID != b.Review.Target.RootID || a.Plan.Root.GUID != b.Review.Target.RootGUID || layoutDigest(a.Plan.StorageLayout) != b.LayoutSHA256 || a.Process.GuestBootID != boot {
			return errors.Join(ErrPublicData, err)
		}
	}
	return nil
}
