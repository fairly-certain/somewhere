package machined

import (
	"context"
	"errors"

	"github.com/fairly-certain/somewhere/runtime/internal/baseinputs"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

const publicSealingCapability = "public-base-sealing-provenance"

// A public build is unique to its original machine and builder, and public data
// is unique to that build. Resolve those retained parents rather than trusting
// a caller-selected completion or copying a second provenance record.
func (r *Registry) publicSealingData(ctx context.Context, machine string, actor uint32, layout string) (*PublicData, error) {
	builder, err := r.builderStorageForMachine(ctx, machine)
	if err != nil {
		return nil, err
	}
	if builder == nil || builder.Request.Profile != ReusableBuilderProfile {
		return nil, nil
	}
	if builder.ActorUID != actor || builder.LayoutID != layout {
		return nil, ErrBuilderPreparation
	}
	var id string
	err = r.db.QueryRowContext(ctx, "SELECT d.id FROM public_base_data d JOIN public_base_builds b ON b.id=d.build_id WHERE b.machine_id=?", machine).Scan(&id)
	if err != nil {
		return nil, errors.Join(ErrBuilderPreparation, err)
	}
	data, err := r.publicData(ctx, id)
	if err != nil || data.Stage != "ready" || data.Result == nil || data.ActorUID != actor {
		return nil, errors.Join(ErrBuilderPreparation, err)
	}
	build, err := r.publicBuild(ctx, data.BuildID)
	if err != nil || build.BuilderID != builder.ID || build.LayoutID != layout {
		return nil, errors.Join(ErrBuilderPreparation, err)
	}
	return &data, nil
}

// Active preparation requires both the current library and selected executable
// to agree. This path is never used to replay completed preparation evidence.
func (r *Registry) publicSealingReview(ctx context.Context, machine string, actor uint32, layout string, inputs *baseseal.Inputs) (*baseseal.Review, error) {
	data, err := r.publicSealingData(ctx, machine, actor, layout)
	if err != nil || data == nil {
		return nil, err
	}
	if inputs == nil {
		return nil, ErrBuilderPreparation
	}
	build, err := r.publicBuild(ctx, data.BuildID)
	if err != nil {
		return nil, err
	}
	approval, err := publicDataApproval(*data, build)
	if err != nil {
		return nil, err
	}
	envelope := basework.DataEnvelope{Schema: 1, DataID: data.ID, Approval: approval, Review: data.Review}
	review, err := baseinputs.InspectPublicSealingInputs(*inputs, envelope, *data.Result)
	if err != nil {
		return nil, errors.Join(ErrBuilderPreparation, err)
	}
	return &review, nil
}

func (r *Registry) checkPublicPreparation(ctx context.Context, item BuilderSealPreparation) error {
	data, err := r.publicSealingData(ctx, item.Binding.MachineID, item.ActorUID, item.Binding.StorageLayoutID)
	if err != nil || data == nil {
		return err
	}
	app := item.Application
	if app == nil || baseinputs.MatchRetainedPublicSealingInputs(app.Inputs, data.Inputs, *data.Result) != nil {
		return ErrBuilderPreparation
	}
	review, target := app.Review.Data, data.Review.Target
	if review.DataPlanSHA256 != data.Inputs.SHA256 || review.DataResultSHA256 != data.Result.ResultSHA256 || review.MachineID != target.MachineID || review.RootID != target.RootID || review.RootGUID != target.RootGUID || review.GuestUser != target.GuestUser || review.GuestMachineID != target.GuestMachineID || review.KernelRelease != target.KernelRelease || review.Platform != target.Platform {
		return ErrBuilderPreparation
	}
	return nil
}

// Every capture and verification consumer resolves the same immutable public
// ancestry. Completed evidence needs no live guest or selected executable.
func (r *Registry) builderPreparation(ctx context.Context, id string) (BuilderSealPreparation, error) {
	read, _ := ctx.Value(retainedPreparationKey{}).(*retainedPreparationRead)
	if read != nil && read.registry == r {
		if item, found := read.items[id]; found {
			return item, nil
		}
	}
	item, err := scanPreparation(r.db.QueryRowContext(ctx, "SELECT "+builderPreparationColumns+" FROM builder_seal_preparations WHERE reservation_id=?", id))
	if err == nil {
		err = r.checkPublicPreparation(ctx, item)
	}
	if err == nil && item.Stage == "prepared" && read != nil && read.registry == r {
		read.items[id] = item
	}
	return item, err
}
