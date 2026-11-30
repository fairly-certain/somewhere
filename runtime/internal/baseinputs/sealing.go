package baseinputs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/gateway"
)

const sealingPlanName = "sealing-plan.json"

// SealingPlan freezes expected data for a later check under writer exclusion.
// It is neither a current database inspection nor a captured-base receipt.
type SealingPlan struct {
	Schema       int          `json:"schema" yaml:"schema"`
	Data         PreparedData `json:"data" yaml:"data"`
	Result       DataResult   `json:"result" yaml:"result"`
	ResultSHA256 string       `json:"result_sha256" yaml:"result_sha256"`
}

type PreparedSealing struct {
	SHA256 string      `json:"sha256" yaml:"sha256"`
	Plan   SealingPlan `json:"plan" yaml:"plan"`
}

// PrepareSealingInputs retains exact producer data and retry identity without
// connecting to a guest, resolving a credential or changing a database.
func PrepareSealingInputs(ctx context.Context, directory string, data PreparedData, receipt []byte) (PreparedSealing, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedSealing{}, err
	}
	prepared, err := prepareSealingInputs(data, receipt)
	if err != nil {
		return PreparedSealing{}, err
	}
	return publishSealingInputs(ctx, directory, prepared)
}

func prepareSealingInputs(data PreparedData, receipt []byte) (PreparedSealing, error) {
	if len(receipt) > 1<<20 {
		return PreparedSealing{}, errors.New("completed data receipt exceeds the metadata size limit")
	}
	var result DataResult
	if err := decode(receipt, &result); err != nil {
		return PreparedSealing{}, err
	}
	canonical, err := canonicalPlan(result)
	if err != nil || !bytes.Equal(receipt, canonical) {
		return PreparedSealing{}, errors.New("completed data receipt is not a canonical producer document")
	}
	plan := SealingPlan{Schema: 1, Data: data, Result: result, ResultSHA256: sum(receipt)}
	if err := validateSealingPlan(plan); err != nil {
		return PreparedSealing{}, err
	}
	encoded, err := canonicalPlan(plan)
	if err != nil {
		return PreparedSealing{}, err
	}
	return PreparedSealing{SHA256: sum(encoded), Plan: plan}, nil
}

func publishSealingInputs(ctx context.Context, directory string, prepared PreparedSealing) (PreparedSealing, error) {
	inputs, err := prepared.RuntimeInputs()
	if err != nil {
		return PreparedSealing{}, err
	}
	if _, err := publishPlan(ctx, directory, sealingPlanName, inputs.Payload); err != nil {
		return PreparedSealing{}, err
	}
	return prepared, nil
}

func validateSealingPlan(plan SealingPlan) error {
	if plan.Schema != 1 {
		return errors.New("unsupported application sealing input schema")
	}
	if err := ValidateDataExecution(plan.Data); err != nil {
		return err
	}
	if err := checkDataResult(plan.Data, plan.Result); err != nil {
		return err
	}
	receipt, err := canonicalPlan(plan.Result)
	if err != nil || sum(receipt) != plan.ResultSHA256 {
		return errors.New("completed data receipt differs from the sealing approval")
	}
	return nil
}

// LoadSealingInputs inspects a retained approval. Only the future runtime
// operation can inspect current data and bind it to a captured generation.
func LoadSealingInputs(ctx context.Context, directory, approved string) (PreparedSealing, error) {
	if err := ordinaryUser(); err != nil {
		return PreparedSealing{}, err
	}
	data, err := readApprovedPlan(ctx, directory, sealingPlanName, approved)
	if err != nil {
		return PreparedSealing{}, err
	}
	plan, err := decodeSealingInputs(baseseal.Inputs{SHA256: approved, Payload: data})
	if err != nil {
		return PreparedSealing{}, err
	}
	return PreparedSealing{SHA256: approved, Plan: plan}, nil
}

// RuntimeInputs exports the exact approved bytes without selecting a verifier.
func (p PreparedSealing) RuntimeInputs() (baseseal.Inputs, error) {
	payload, err := canonicalPlan(p.Plan)
	if err != nil {
		return baseseal.Inputs{}, err
	}
	inputs := baseseal.Inputs{SHA256: p.SHA256, Payload: payload}
	if _, err := InspectSealingInputs(inputs); err != nil {
		return baseseal.Inputs{}, err
	}
	return inputs, nil
}

func decodeSealingInputs(inputs baseseal.Inputs) (SealingPlan, error) {
	if err := inputs.Validate(); err != nil {
		return SealingPlan{}, err
	}
	var plan SealingPlan
	if err := decode(inputs.Payload, &plan); err != nil {
		return SealingPlan{}, fmt.Errorf("invalid public sealing approval: %w", err)
	}
	if err := validateSealingPlan(plan); err != nil {
		return SealingPlan{}, err
	}
	canonical, err := canonicalPlan(plan)
	if err != nil || !bytes.Equal(canonical, inputs.Payload) {
		return SealingPlan{}, errors.New("sealing inputs are not a canonical producer document")
	}
	return plan, nil
}

// InspectSealingInputs is the fixed pinned binary's pure metadata boundary.
// It reads no user configuration, credentials, guest files or database state.
func InspectSealingInputs(inputs baseseal.Inputs) (baseseal.Review, error) {
	plan, err := decodeSealingInputs(inputs)
	if err != nil {
		return baseseal.Review{}, err
	}
	route, err := sealingNPMRouting(plan)
	if err != nil {
		return baseseal.Review{}, err
	}
	target := plan.Data.Plan.Build.Plan.Spec.Target
	cfg, err := buildConfiguration(plan.Data.Plan.Build.Plan)
	if err != nil {
		return baseseal.Review{}, err
	}
	review := baseseal.Review{LocalVersion: plan.Result.LocalVersion, Schema: 1, SealingSHA256: inputs.SHA256, MachineID: target.MachineID, RootID: target.RootID, RootGUID: target.RootGUID, GuestUser: target.GuestUser, GuestMachineID: target.GuestMachineID, KernelRelease: target.KernelRelease, Platform: plan.Data.Plan.Build.Plan.Spec.Platform, DataPlanSHA256: plan.Data.SHA256, DataResultSHA256: plan.ResultSHA256, RoutingSHA256: sum(route), LocalPort: cfg.Database.LocalPort}
	return review, review.Validate()
}

func sealingNPMRouting(plan SealingPlan) ([]byte, error) {
	build := plan.Data.Plan.Build.Plan.Spec
	if build.Network == nil || build.Network.Mode == gateway.ModeDirect {
		return gateway.NPMRouting(gateway.ModeDirect, "")
	}
	return gateway.NPMRouting(build.Network.Mode, net.JoinHostPort(build.Target.HostAlias, strconv.Itoa(int(build.Network.SocksPort))))
}
