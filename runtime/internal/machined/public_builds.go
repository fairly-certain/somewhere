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

const ReusableBuilderProfile = basework.BuilderProfile
const publicBuildCapability = "public-base-builds"

// ExternalBasePackCapability advertises native admission for pinned workload archives.
const ExternalBasePackCapability = "external-base-packs"
const publicBuildColumns = "id,builder_id,machine_id,layout_id,actor_uid,request_id,inputs_sha256,stage,record"

var ErrPublicBuild = errors.New("public base work requires its fresh protected builder, exact approved inputs and checked acknowledgements")

type PublicBuildRequest struct {
	RequestID       string          `json:"request_id" yaml:"request_id"`
	MachineID       string          `json:"machine_id" yaml:"machine_id"`
	StorageLayoutID string          `json:"storage_layout_id" yaml:"storage_layout_id"`
	Inputs          basework.Inputs `json:"inputs" yaml:"inputs"`
}

type PublicBuild struct {
	ID           string           `json:"id" yaml:"id"`
	BuilderID    string           `json:"builder_id" yaml:"builder_id"`
	LayoutID     string           `json:"layout_id" yaml:"layout_id"`
	LayoutSHA256 string           `json:"layout_sha256" yaml:"layout_sha256"`
	ActorUID     uint32           `json:"actor_uid" yaml:"actor_uid"`
	RequestID    string           `json:"request_id" yaml:"request_id"`
	Inputs       basework.Inputs  `json:"inputs" yaml:"inputs"`
	Review       basework.Review  `json:"review" yaml:"review"`
	Stage        string           `json:"stage" yaml:"stage"`
	Result       *basework.Result `json:"result,omitempty" yaml:"result,omitempty"`
	CreatedAt    time.Time        `json:"created_at" yaml:"created_at"`
	UpdatedAt    time.Time        `json:"updated_at" yaml:"updated_at"`
}

type PublicBuildFile struct {
	Position    int       `json:"position" yaml:"position"`
	Name        string    `json:"name" yaml:"name"`
	SHA256      string    `json:"sha256" yaml:"sha256"`
	Bytes       int64     `json:"bytes" yaml:"bytes"`
	AttemptID   string    `json:"attempt_id,omitempty" yaml:"attempt_id,omitempty"`
	GuestBootID string    `json:"guest_boot_id,omitempty" yaml:"guest_boot_id,omitempty"`
	CheckedAt   time.Time `json:"checked_at,omitempty" yaml:"checked_at,omitempty"`
}

func validatePublicBuild(w PublicBuild) error {
	if !importIDPattern.MatchString(w.ID) || !importIDPattern.MatchString(w.BuilderID) || !importIDPattern.MatchString(w.LayoutID) || !importIDPattern.MatchString(w.RequestID) || !artifactDigestPattern.MatchString(w.LayoutSHA256) || w.Inputs.Validate() != nil || w.Review.Validate() != nil || w.Inputs.SHA256 != w.Review.InputsSHA256 || w.CreatedAt.IsZero() || w.UpdatedAt.Before(w.CreatedAt) || w.Stage != "planned" && w.Stage != "building" && w.Stage != "ready" || (w.Result != nil) != (w.Stage == "ready") {
		return ErrPublicBuild
	}
	if w.Result != nil && w.Result.Validate(w.Review) != nil {
		return ErrPublicBuild
	}
	return nil
}

func scanPublicBuild(row interface{ Scan(...any) error }) (PublicBuild, error) {
	var w PublicBuild
	var id, builder, machine, layout, request, inputs, stage string
	var actor uint32
	var raw []byte
	if err := row.Scan(&id, &builder, &machine, &layout, &actor, &request, &inputs, &stage, &raw); err != nil {
		return w, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&w) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || validatePublicBuild(w) != nil || w.ID != id || w.BuilderID != builder || w.Review.Target.MachineID != machine || w.LayoutID != layout || w.ActorUID != actor || w.RequestID != request || w.Inputs.SHA256 != inputs || w.Stage != stage {
		return w, ErrPublicBuild
	}
	return w, nil
}

func (r *Registry) publicBuild(ctx context.Context, id string) (PublicBuild, error) {
	w, err := scanPublicBuild(r.db.QueryRowContext(ctx, "SELECT "+publicBuildColumns+" FROM public_base_builds WHERE id=?", id))
	if err != nil {
		return w, err
	}
	b, err := r.builderStorage(ctx, w.BuilderID)
	if err != nil || b.Stage != "ready" || b.Request.Profile != ReusableBuilderProfile || b.ActorUID != w.ActorUID || b.Layout == nil || b.LayoutID != w.LayoutID || layoutDigest(b.Layout) != w.LayoutSHA256 || b.Machine.ID != w.Review.Target.MachineID || b.Root == nil || b.Root.ID != w.Review.Target.RootID || b.Root.GUID != w.Review.Target.RootGUID || b.Root.GenerationID != "" || b.Root.CloneSource != (VolumeCloneOrigin{}) || b.Machine.GuestUser != w.Review.Target.GuestUser || "linux-"+b.Machine.Architecture != w.Review.Target.Platform || b.Machine.KernelRelease != w.Review.Target.KernelRelease {
		return w, errors.Join(ErrPublicBuild, err)
	}
	if w.Result != nil {
		if err := r.publicBuildReadyInputs(ctx, w); err != nil {
			return w, err
		}
		if err := r.publicBuildExecutionBoot(ctx, w, w.Result.GuestBootID); err != nil {
			return w, err
		}
	}
	return w, nil
}

func (r *Registry) PublicBuilds(ctx context.Context, actor uint32) ([]PublicBuild, error) {
	rows, err := r.db.QueryContext(ctx, "SELECT id FROM public_base_builds WHERE actor_uid=? ORDER BY id", actor)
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
	items := []PublicBuild{}
	for _, id := range ids {
		w, err := r.publicBuild(ctx, id)
		if err != nil {
			return nil, err
		}
		items = append(items, w)
	}
	return items, nil
}

func (r *Registry) publicBuildBusy(ctx context.Context, machine string) error {
	var stage string
	err := r.db.QueryRowContext(ctx, "SELECT stage FROM public_base_builds WHERE machine_id=?", machine).Scan(&stage)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stage == "ready" {
		return nil
	}
	return errors.Join(ErrPublicBuild, err)
}
