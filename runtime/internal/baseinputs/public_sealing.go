package baseinputs

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/basework"
)

// PreparePublicSealingInputs uses the exact completed data and build records.
// The runtime must resolve their durable ancestry; this is only public metadata.
func PreparePublicSealingInputs(ctx context.Context, directory string, envelope basework.DataEnvelope, completed basework.DataResult) (PreparedSealing, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedSealing{}, err
	}
	prepared, err := publicSealingInputs(envelope, completed)
	if err != nil {
		return PreparedSealing{}, err
	}
	return publishSealingInputs(ctx, directory, prepared)
}

// InspectPublicSealingInputs compares the whole canonical sealing document to
// the retained producer bytes, without filesystem, guest or credential access.
func InspectPublicSealingInputs(inputs baseseal.Inputs, envelope basework.DataEnvelope, completed basework.DataResult) (baseseal.Review, error) {
	prepared, err := publicSealingInputs(envelope, completed)
	if err != nil {
		return baseseal.Review{}, err
	}
	expected, err := prepared.RuntimeInputs()
	if err != nil || inputs.SHA256 != expected.SHA256 || !bytes.Equal(inputs.Payload, expected.Payload) {
		return baseseal.Review{}, basework.ErrWork
	}
	return InspectSealingInputs(inputs)
}

func publicSealingInputs(envelope basework.DataEnvelope, completed basework.DataResult) (PreparedSealing, error) {
	if envelope.Validate() != nil || completed.Validate(envelope.Review) != nil {
		return PreparedSealing{}, basework.ErrWork
	}
	data, review, err := inspectPublicData(envelope.Approval, envelope.Review.CompanionSHA256)
	if err != nil || review != envelope.Review {
		return PreparedSealing{}, basework.ErrWork
	}
	prepared, err := prepareSealingInputs(data, completed.Receipt)
	if err != nil {
		return prepared, err
	}
	actual := prepared.Plan.Result
	if actual.GuestBootID != completed.GuestBootID || !actual.StartedAt.Equal(completed.StartedAt) || !actual.CompletedAt.Equal(completed.CompletedAt) {
		return PreparedSealing{}, basework.ErrWork
	}
	return prepared, nil
}

// MatchRetainedPublicSealingInputs checks an already acknowledged source by
// exact bytes. It deliberately does not reapprove an old provisioning recipe,
// configuration schema or SQL policy using today's execution library.
func MatchRetainedPublicSealingInputs(inputs baseseal.Inputs, data basework.Inputs, completed basework.DataResult) error {
	if inputs.Validate() != nil || data.Validate() != nil || completed.InputsSHA256 != data.SHA256 || len(completed.Receipt) == 0 || len(completed.Receipt) > basework.MaxReceiptBytes || sum(completed.Receipt) != completed.ResultSHA256 {
		return basework.ErrWork
	}
	// Raw documents retain the producer's field order and values, while the
	// canonical encoder places them at their original sealing indentation.
	expected := struct {
		Schema int `json:"schema"`
		Data   struct {
			SHA256 string          `json:"sha256"`
			Plan   json.RawMessage `json:"plan"`
		} `json:"data"`
		Result       json.RawMessage `json:"result"`
		ResultSHA256 string          `json:"result_sha256"`
	}{Schema: 1, Result: completed.Receipt, ResultSHA256: completed.ResultSHA256}
	expected.Data.SHA256, expected.Data.Plan = data.SHA256, data.Payload
	raw, err := canonicalPlan(expected)
	if err != nil || !bytes.Equal(raw, inputs.Payload) {
		return basework.ErrWork
	}
	return nil
}
