package machined

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

const publicDataCapability = "public-base-data"
const publicDataColumns = "id,build_id,actor_uid,request_id,inputs_sha256,stage,record"

var ErrPublicData = errors.New("public data work requires its retained completed build, exact approved plan and bound producer acknowledgement")

type PublicDataRequest struct {
	RequestID string          `json:"request_id" yaml:"request_id"`
	BuildID   string          `json:"build_id" yaml:"build_id"`
	Inputs    basework.Inputs `json:"inputs" yaml:"inputs"`
}

type PublicData struct {
	ID        string               `json:"id" yaml:"id"`
	BuildID   string               `json:"build_id" yaml:"build_id"`
	ActorUID  uint32               `json:"actor_uid" yaml:"actor_uid"`
	RequestID string               `json:"request_id" yaml:"request_id"`
	Inputs    basework.Inputs      `json:"inputs" yaml:"inputs"`
	Review    basework.DataReview  `json:"review" yaml:"review"`
	Stage     string               `json:"stage" yaml:"stage"`
	Result    *basework.DataResult `json:"result,omitempty" yaml:"result,omitempty"`
	CreatedAt time.Time            `json:"created_at" yaml:"created_at"`
	UpdatedAt time.Time            `json:"updated_at" yaml:"updated_at"`
}

func validatePublicData(w PublicData) error {
	if !importIDPattern.MatchString(w.ID) || !importIDPattern.MatchString(w.BuildID) || !importIDPattern.MatchString(w.RequestID) || w.Inputs.Validate() != nil || w.Review.Validate() != nil || w.Inputs.SHA256 != w.Review.InputsSHA256 || w.BuildID != w.Review.PublicBuildID || w.CreatedAt.IsZero() || w.UpdatedAt.Before(w.CreatedAt) || w.Stage != "planned" && w.Stage != "preparing" && w.Stage != "ready" || (w.Result != nil) != (w.Stage == "ready") {
		return ErrPublicData
	}
	if w.Result != nil && w.Result.Validate(w.Review) != nil {
		return ErrPublicData
	}
	return nil
}

func scanPublicData(row interface{ Scan(...any) error }) (PublicData, error) {
	var w PublicData
	var id, build, request, inputs, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &build, &actor, &request, &inputs, &stage, &raw); err != nil {
		return w, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&w) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) || validatePublicData(w) != nil || w.ID != id || w.BuildID != build || w.ActorUID != actor || w.RequestID != request || w.Inputs.SHA256 != inputs || w.Stage != stage {
		return w, ErrPublicData
	}
	return w, nil
}

func publicDataApproval(w PublicData, b PublicBuild) (basework.DataApproval, error) {
	if b.Stage != "ready" || b.Result == nil || len(b.Result.Receipt) == 0 || b.ID != w.BuildID || b.ActorUID != w.ActorUID {
		return basework.DataApproval{}, ErrPublicData
	}
	approval := basework.DataApproval{Inputs: w.Inputs, Build: basework.Envelope{Schema: 1, BuildID: b.ID, Inputs: b.Inputs, Review: b.Review}, Completed: *b.Result}
	envelope := basework.DataEnvelope{Schema: 1, DataID: w.ID, Approval: approval, Review: w.Review}
	return approval, envelope.Validate()
}

func (r *Registry) publicData(ctx context.Context, id string) (PublicData, error) {
	w, err := scanPublicData(r.db.QueryRowContext(ctx, "SELECT "+publicDataColumns+" FROM public_base_data WHERE id=?", id))
	if err != nil {
		return w, err
	}
	build, err := r.publicBuild(ctx, w.BuildID)
	if err != nil {
		return w, err
	}
	if _, err := publicDataApproval(w, build); err != nil {
		return w, err
	}
	if w.Result != nil {
		if err := r.publicDataExecutionBoot(ctx, w, build, w.Result.GuestBootID); err != nil {
			return w, err
		}
	}
	return w, nil
}

func (r *Registry) PublicData(ctx context.Context, actor uint32) ([]PublicData, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM public_base_data WHERE actor_uid=? ORDER BY id", actor)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, err
	}
	items := []PublicData{}
	for _, id := range ids {
		w, err := r.publicData(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, w)
	}
	return items, nil
}

func (r *Registry) publicDataBusy(ctx context.Context, machine string) error {
	var stage string
	err := r.db.QueryRowContext(ctx, "SELECT d.stage FROM public_base_data d JOIN public_base_builds b ON b.id=d.build_id WHERE b.machine_id=?", machine).Scan(&stage)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stage == "ready" {
		return nil
	}
	return errors.Join(ErrPublicData, err)
}
