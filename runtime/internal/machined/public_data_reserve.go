package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

type publicDataHost interface {
	ReviewPublicData(context.Context, basework.DataApproval, string) (basework.DataReview, error)
	CheckPublicDataProcess() error
}

// ReservePublicData resolves the stored build receipt rather than accepting a
// caller's completion, selected executable, target, route or review.
func (r *Registry) ReservePublicData(ctx context.Context, q PublicDataRequest, actor uint32) (PublicData, error) {
	var w PublicData
	if !importIDPattern.MatchString(q.RequestID) || !importIDPattern.MatchString(q.BuildID) || q.Inputs.Validate() != nil {
		return w, ErrPublicData
	}
	q.Inputs.Payload = bytes.Clone(q.Inputs.Payload)
	if prior, found, err := r.publicDataReplay(ctx, q, actor); found || err != nil {
		return prior, err
	}
	build, err := r.publicBuild(ctx, q.BuildID)
	if err != nil || build.ActorUID != actor || build.Stage != "ready" || build.Result == nil || len(build.Result.Receipt) == 0 {
		return w, errors.Join(ErrPublicData, err)
	}
	ctx, finish, err := r.beginPublicBuildOperation(ctx, build)
	if err != nil {
		return w, err
	}
	defer finish()
	if prior, found, err := r.publicDataReplay(ctx, q, actor); found || err != nil {
		return prior, err
	}
	var count int
	if err := r.db.QueryRowContext(ctx, "SELECT count(*) FROM public_base_data WHERE build_id=?", q.BuildID).Scan(&count); err != nil || count != 0 {
		return w, errors.Join(ErrPublicData, err)
	}
	r.storageMu.Lock()
	builder, err := r.reusableBuilderSource(ctx, build.Review.Target.MachineID, build.LayoutID, actor)
	r.storageMu.Unlock()
	if err != nil {
		return w, err
	}
	approval := basework.DataApproval{Inputs: q.Inputs, Build: basework.Envelope{Schema: 1, BuildID: build.ID, Inputs: build.Inputs, Review: build.Review}, Completed: *build.Result}
	host, ok := r.launcher.(publicDataHost)
	if !ok {
		return w, ErrPublicData
	}
	review, err := host.ReviewPublicData(ctx, approval, build.Review.CompanionSHA256)
	if err != nil {
		return w, err
	}
	target, err := r.readPublicBuilderFacts(ctx, builder)
	if err != nil || target != review.Target {
		return w, errors.Join(ErrPublicData, err)
	}
	id, err := newResourceID()
	if err != nil {
		return w, err
	}
	now := time.Now().UTC()
	w = PublicData{ID: id, BuildID: q.BuildID, ActorUID: actor, RequestID: q.RequestID, Inputs: q.Inputs, Review: review, Stage: "planned", CreatedAt: now, UpdatedAt: now}
	if validatePublicData(w) != nil {
		return w, ErrPublicData
	}
	if _, err := publicDataApproval(w, build); err != nil {
		return w, err
	}
	raw, err := json.Marshal(w)
	if err != nil {
		return w, err
	}
	_, err = r.db.ExecContext(ctx, "INSERT INTO public_base_data("+publicDataColumns+") VALUES(?,?,?,?,?,?,?)", w.ID, w.BuildID, actor, w.RequestID, w.Inputs.SHA256, w.Stage, raw)
	return w, err
}

func (r *Registry) publicDataReplay(ctx context.Context, q PublicDataRequest, actor uint32) (PublicData, bool, error) {
	var id string
	err := r.db.QueryRowContext(ctx, "SELECT id FROM public_base_data WHERE actor_uid=? AND request_id=?", actor, q.RequestID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return PublicData{}, false, nil
	}
	if err != nil {
		return PublicData{}, false, err
	}
	w, err := r.publicData(ctx, id)
	if err != nil || w.BuildID != q.BuildID || w.Inputs.SHA256 != q.Inputs.SHA256 || !bytes.Equal(w.Inputs.Payload, q.Inputs.Payload) {
		return w, true, errors.Join(ErrPublicData, err)
	}
	return w, true, nil
}
