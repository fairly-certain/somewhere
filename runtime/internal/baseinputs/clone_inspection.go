package baseinputs

import (
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

// ReviewCloneInputs runs in the selected executable before any guest effect.
// Its full binary digest identifies the compiled inspection policy and children.
func ReviewCloneInputs(inputs baseseal.Inputs, verifier string) (baseverify.Recipe, error) {
	data, err := InspectSealingInputs(inputs)
	if err != nil {
		return baseverify.Recipe{}, err
	}
	plan, err := decodeSealingInputs(inputs)
	if err != nil {
		return baseverify.Recipe{}, err
	}
	tools, err := canonicalPlan(plan.Data.Plan.BuildResult.Versions)
	if err != nil {
		return baseverify.Recipe{}, err
	}
	return baseverify.NewRecipe(data, plan.Data.Plan.Build.Plan.InputsSHA256, sum(tools), verifier)
}
