package machined

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

func (r *Registry) publicBuildFiles(ctx context.Context, w PublicBuild) ([]PublicBuildFile, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT position,name,sha256,bytes,attempt_id,guest_boot_id,checked_at FROM public_base_build_files WHERE build_id=? ORDER BY position", w.ID)
	if err != nil {
		return nil, err
	}
	files := []PublicBuildFile{}
	for rows.Next() {
		var f PublicBuildFile
		var attempt, boot, checked sql.NullString
		if err := rows.Scan(&f.Position, &f.Name, &f.SHA256, &f.Bytes, &attempt, &boot, &checked); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if f.Position != len(files) || f.Position >= len(w.Review.Files) || f.Name != w.Review.Files[f.Position].Name || f.SHA256 != w.Review.Files[f.Position].SHA256 || f.Bytes != w.Review.Files[f.Position].Bytes || attempt.Valid != boot.Valid || attempt.Valid != checked.Valid {
			_ = rows.Close()
			return nil, ErrPublicBuild
		}
		if attempt.Valid {
			f.AttemptID, f.GuestBootID = attempt.String, boot.String
			f.CheckedAt, err = time.Parse(time.RFC3339Nano, checked.String)
			if err != nil || !importIDPattern.MatchString(f.AttemptID) || !bootIDPattern.MatchString(f.GuestBootID) || f.CheckedAt.IsZero() {
				_ = rows.Close()
				return nil, ErrPublicBuild
			}
		}
		files = append(files, f)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	if len(files) != len(w.Review.Files) {
		return nil, ErrPublicBuild
	}
	for _, f := range files {
		if f.AttemptID == "" {
			continue
		}
		a, err := r.launchAttempt(ctx, f.AttemptID)
		if err != nil || a.MachineID != w.Review.Target.MachineID || a.Plan.Root.ID != w.Review.Target.RootID || a.Plan.Root.GUID != w.Review.Target.RootGUID || layoutDigest(a.Plan.StorageLayout) != w.LayoutSHA256 || a.Process.GuestBootID != f.GuestBootID {
			return nil, errors.Join(ErrPublicBuild, err)
		}
	}
	return files, nil
}

func (r *Registry) PublicBuildFiles(ctx context.Context, id string, actor uint32) ([]PublicBuildFile, error) {
	w, err := r.publicBuild(ctx, id)
	if err != nil || w.ActorUID != actor {
		return nil, errors.Join(ErrPublicBuild, err)
	}
	return r.publicBuildFiles(ctx, w)
}
