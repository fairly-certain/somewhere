package baseinputs

import (
	"context"
	"errors"
	"reflect"

	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// PreparePublicData consumes exact producer bytes retained by the public build
// owner. It performs no guest action, credential resolution or database I/O.
func PreparePublicData(ctx context.Context, directory string, inputs basework.Inputs, completed basework.Result) (PreparedData, error) {
	build, review, err := publicBuildCompletion(inputs, completed)
	if err != nil {
		return PreparedData{}, err
	}
	return PrepareData(ctx, directory, build, completed.Receipt, review.CompanionSHA256)
}

func publicBuildCompletion(inputs basework.Inputs, completed basework.Result) (PreparedBuild, basework.Review, error) {
	build, review, err := publicBuildApproval(inputs)
	if err != nil || completed.Validate(review) != nil || len(completed.Receipt) == 0 {
		return build, review, errors.Join(basework.ErrWork, err)
	}
	var actual BuildResult
	if decode(completed.Receipt, &actual) != nil || actual.GuestBootID != completed.GuestBootID || !actual.StartedAt.Equal(completed.StartedAt) || !actual.CompletedAt.Equal(completed.CompletedAt) {
		return build, review, basework.Refused("decode(completed.Receipt, &actual) != nil || actual.GuestBootID != completed.GuestBootID || !actual.StartedAt.Equal(completed.StartedAt) || !actual.CompletedAt.Equal(completed.CompletedAt)")
	}
	return build, review, nil
}

// PrepareDataWork reads the existing data-plan owner under the host account.
// No credential or guest file is part of this bounded public approval.
func PrepareDataWork(ctx context.Context, directory, approved string) (basework.Inputs, error) {
	prepared, err := LoadData(ctx, directory, approved)
	if err != nil {
		return basework.Inputs{}, err
	}
	if err := ValidateDataExecution(prepared); err != nil {
		return basework.Inputs{}, err
	}
	raw, err := canonicalPlan(prepared.Plan)
	if err != nil || sum(raw) != approved {
		return basework.Inputs{}, errors.Join(basework.ErrWork, err)
	}
	return basework.Inputs{SHA256: approved, Payload: raw}, nil
}

// InspectPublicDataInputs is pure metadata inspection. Both the selected
// executable and the execution library must accept the exact frozen source.
func InspectPublicDataInputs(a basework.DataApproval, verifier string) (basework.DataReview, error) {
	_, review, err := inspectPublicData(a, verifier)
	return review, err
}

func inspectPublicData(a basework.DataApproval, verifier string) (PreparedData, basework.DataReview, error) {
	var review basework.DataReview
	build, source, err := publicBuildCompletion(a.Build.Inputs, a.Completed)
	if err != nil || a.Build.Validate() != nil || a.Inputs.Validate() != nil || source.CompanionSHA256 != verifier || !reflect.DeepEqual(a.Build.Review, source) {
		return PreparedData{}, review, errors.Join(basework.ErrWork, err)
	}
	prepared, err := decodeDataPlan(a.Inputs.Payload, a.Inputs.SHA256)
	if err != nil || ValidateDataExecution(prepared) != nil || prepared.Plan.Build.SHA256 != build.SHA256 || prepared.Plan.BuildResultSHA256 != a.Completed.ResultSHA256 || prepared.Plan.CompanionSHA256 != verifier {
		return prepared, review, errors.Join(basework.ErrWork, err)
	}
	review = basework.DataReview{Schema: 1, InputsSHA256: a.Inputs.SHA256, PublicBuildID: a.Build.BuildID, PublicBuildInputsSHA256: a.Build.Inputs.SHA256, BuildSHA256: source.BuildSHA256, BuildResultSHA256: a.Completed.ResultSHA256, SourceSHA256: source.SourceSHA256, CompanionSHA256: verifier, Target: source.Target}
	return prepared, review, review.Validate()
}

func publicBuildApproval(inputs basework.Inputs) (PreparedBuild, basework.Review, error) {
	var metadata buildWorkMetadata
	if inputs.Validate() != nil || decode(inputs.Payload, &metadata) != nil {
		return PreparedBuild{}, basework.Review{}, basework.Refused("inputs.Validate() != nil || decode(inputs.Payload, &metadata) != nil")
	}
	build, err := decodeBuildPlan(metadata.BuildPlan, metadata.BuildSHA256)
	if err != nil {
		return build, basework.Review{}, err
	}
	review, err := InspectBuildWork(inputs, build.Plan.Spec.CompanionSHA256)
	return build, review, err
}
