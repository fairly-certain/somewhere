package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// ReservePublicBuild freezes work selected by the pinned runtime executable.
// The request supplies an approval, never a review, receipt or command vector.
func (r *Registry) ReservePublicBuild(ctx context.Context, q PublicBuildRequest, actor uint32) (PublicBuild, error) {
	var w PublicBuild
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.MachineID) || !importIDPattern.MatchString(q.StorageLayoutID) || q.Inputs.Validate() != nil {
		return w, failedAt(publicStepRequest, errors.Join(ErrPublicBuild, errors.New("request needs a request ID, a machine ID, a storage layout ID and valid inputs")))
	}
	q.Inputs.Payload = bytes.Clone(q.Inputs.Payload)
	if prior, found, err := r.publicBuildReplay(ctx, q, actor); found || err != nil {
		return prior, failedAt(publicStepReplay, err)
	}
	finish, err := r.beginMachineState(ctx, q.MachineID)
	if err != nil {
		return w, failedAt(publicStepBuilder, err)
	}
	defer finish()
	if prior, found, err := r.publicBuildReplay(ctx, q, actor); found || err != nil {
		return prior, failedAt(publicStepReplay, err)
	}
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM public_base_builds WHERE machine_id=?", q.MachineID).Scan(&count); err != nil || count != 0 {
		return w, failedAt(publicStepPriorBuild, errors.Join(ErrPublicBuild, fmt.Errorf("builder %s already has %d public build(s); a builder carries one", q.MachineID, count), err))
	}
	// Reject historical builders before contacting native storage or a guest.
	// Their existing work still replays through the retained operation above.
	original, err := r.builderStorageForMachine(ctx, q.MachineID)
	if err != nil || original == nil || original.Image == nil || original.Request.ImagePolicy == "" {
		return w, failedAt(publicStepBuilder, errors.Join(ErrPublicBuild, fmt.Errorf("builder %s was not reserved through reusable-image admission", q.MachineID), err))
	}
	r.storageMu.Lock()
	b, err := r.reusableBuilderSource(ctx, q.MachineID, q.StorageLayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return w, failedAt(publicStepSource, err)
	}
	host, ok := r.launcher.(publicBuildHost)
	if !ok {
		return w, failedAt(publicStepReview, errors.Join(ErrPublicBuild, errors.New("this launcher cannot review public builds")))
	}
	review, err := host.ReviewPublicBuild(ctx, q.Inputs, "")
	if err != nil || review.Validate() != nil || review.InputsSHA256 != q.Inputs.SHA256 {
		return w, failedAt(publicStepReview, errors.Join(ErrPublicBuild, errors.New("the companion's review of the inputs is invalid or names other inputs"), err))
	}
	target, err := r.readPublicBuilderFacts(ctx, b)
	if err != nil || target != review.Target {
		return w, failedAt(publicStepFacts, errors.Join(ErrPublicBuild, fmt.Errorf("builder facts %+v differ from the reviewed target %+v", target, review.Target), err))
	}
	id, err := newResourceID()
	if err != nil {
		return w, err
	}
	now := time.Now().UTC()
	w = PublicBuild{ID: id, BuilderID: b.ID, LayoutID: b.LayoutID, LayoutSHA256: layoutDigest(b.Layout), ActorUID: actor, RequestID: q.RequestID, Inputs: q.Inputs, Review: review, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if err := validatePublicBuild(w); err != nil {
		return w, err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return w, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return w, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "INSERT INTO public_base_builds("+publicBuildColumns+") VALUES(?,?,?,?,?,?,?,?,?)", w.ID, w.BuilderID, q.MachineID, w.LayoutID, actor, q.RequestID, q.Inputs.SHA256, w.Stage, raw); err != nil {
		return w, err
	}
	for i, file := range review.Files {
		if _, err := tx.ExecContext(ctx, "INSERT INTO public_base_build_files(build_id,position,name,sha256,bytes) VALUES(?,?,?,?,?)", w.ID, i, file.Name, file.SHA256, file.Bytes); err != nil {
			return w, err
		}
	}
	return w, tx.Commit()
}

func (r *Registry) publicBuildReplay(ctx context.Context, q PublicBuildRequest, actor uint32) (PublicBuild, bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM public_base_builds WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicBuild{}, false, nil
	}
	if err != nil {
		return PublicBuild{}, false, err
	}
	w, err := r.publicBuild(ctx, id)
	if err != nil || w.Review.Target.MachineID != q.MachineID || w.LayoutID != q.StorageLayoutID || w.Inputs.SHA256 != q.Inputs.SHA256 || !bytes.Equal(w.Inputs.Payload, q.Inputs.Payload) {
		return w, true, errors.Join(ErrPublicBuild, fmt.Errorf("request %s already names public build %s with another machine, layout or inputs", q.RequestID, id), err)
	}
	return w, true, nil
}
