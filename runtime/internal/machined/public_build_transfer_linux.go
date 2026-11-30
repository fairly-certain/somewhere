package machined

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/guestfiles"
)

// Uploads are public approved input bytes, never the data authentication path.
// Anonymous scratch is checked before opening a guest stream and dies with its
// descriptor, including after cancellation, disk pressure and manager death.
func (r *Registry) spoolPublicBuildFile(ctx context.Context, input io.Reader, f PublicBuildFile) (*os.File, error) {
	if err := requireArtifactSpace(r.directory, f.Bytes); err != nil {
		return nil, err
	}
	file, err := os.CreateTemp(r.directory, ".public-build-input-")
	if err != nil {
		return nil, err
	}
	if err := os.Remove(file.Name()); err != nil {
		_ = file.Close()
		return nil, err
	}
	hash := sha256.New()
	count, err := io.Copy(io.MultiWriter(file, hash), launchReader{ctx: ctx, reader: io.LimitReader(input, f.Bytes+1)})
	if err != nil || count != f.Bytes || hex.EncodeToString(hash.Sum(nil)) != f.SHA256 {
		_ = file.Close()
		return nil, errors.Join(ErrPublicBuild, err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, err
	}
	return file, nil
}

func (r *Registry) TransferPublicBuildFile(ctx context.Context, id string, position int, input io.ReadCloser, actor uint32) (PublicBuildFile, error) {
	var empty PublicBuildFile
	if input == nil {
		return empty, ErrPublicBuild
	}
	defer func() { _ = input.Close() }()
	w, err := r.publicBuild(ctx, id)
	if err != nil || w.ActorUID != actor || position < 0 || position >= len(w.Review.Files) {
		return empty, errors.Join(ErrPublicBuild, err)
	}
	ctx, finish, err := r.beginPublicBuildOperation(ctx, w)
	if err != nil {
		return empty, err
	}
	defer finish()
	stop := context.AfterFunc(ctx, func() { _ = input.Close() })
	defer stop()
	w, err = r.publicBuild(ctx, id)
	if err != nil {
		return empty, err
	}
	files, err := r.publicBuildFiles(ctx, w)
	if err != nil {
		return empty, err
	}
	f := files[position]
	if f.AttemptID != "" {
		return f, nil
	}
	if w.Stage != "planned" {
		return empty, ErrPublicBuild
	}
	file, err := r.spoolPublicBuildFile(ctx, input, f)
	if err != nil {
		return empty, err
	}
	defer func() { _ = file.Close() }()
	r.storageMu.Lock()
	b, err := r.reusableBuilderSource(ctx, w.Review.Target.MachineID, w.LayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return empty, err
	}
	connection, attempt, err := r.openPublicBuildGuest(ctx, b)
	if err != nil {
		return empty, err
	}
	target := filepath.Join("/home", w.Review.Target.GuestUser, ".cache", "somewhere", "base-builds", w.Review.BuildSHA256, filepath.FromSlash(f.Name))
	if err := guestfiles.SendFile(ctx, connection, file, target, guestfiles.Metadata{Size: f.Bytes, SHA256: f.SHA256, Mode: 0o400}, w.Review.Target.GuestUser, attempt.Process.GuestBootID); err != nil {
		return empty, err
	}
	f.AttemptID, f.GuestBootID, f.CheckedAt = attempt.ID, attempt.Process.GuestBootID, time.Now().UTC()
	result, err := r.db.ExecContext(ctx, "UPDATE public_base_build_files SET attempt_id=?,guest_boot_id=?,checked_at=? WHERE build_id=? AND position=? AND attempt_id IS NULL", f.AttemptID, f.GuestBootID, f.CheckedAt.Format(time.RFC3339Nano), id, position)
	if err := diskJournalResult(result, err); err != nil {
		return empty, err
	}
	return f, nil
}
