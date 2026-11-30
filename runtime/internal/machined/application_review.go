package machined

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"github.com/fairly-certain/somewhere/runtime/internal/guestcredentials"
)

const emptySystemContainerPolicy = "empty-system-container-stores-v1"
const emptyContainerStoresV2 = "empty-container-stores-v2"

func validContainerPolicy(policy string) bool {
	return policy == emptySystemContainerPolicy || policy == emptyContainerStoresV2
}

// ApplicationInputReview binds a pure metadata review to the exact binary and
// parent recipe selected by the runtime. It is not guest preparation evidence.
type ApplicationInputReview struct {
	ContainerPolicy string          `json:"container_policy,omitempty" yaml:"container_policy,omitempty"`
	StorageSHA256   string          `json:"storage_sha256,omitempty" yaml:"storage_sha256,omitempty"`
	Data            baseseal.Review `json:"data" yaml:"data"`
	VerifierSHA256  string          `json:"verifier_sha256" yaml:"verifier_sha256"`
	RecipeSHA256    string          `json:"recipe_sha256" yaml:"recipe_sha256"`
}

// ReviewApplicationRecipe runs in the selected pinned binary. The runtime must
// compare the returned binary digest with the descriptor it actually executed.
func ReviewApplicationRecipe(data baseseal.Review, verifierSHA256 string) (ApplicationInputReview, error) {
	if data.Validate() != nil || !artifactDigestPattern.MatchString(verifierSHA256) {
		return ApplicationInputReview{}, ErrBuilderPreparation
	}
	checks := []preparationCheck{}
	for _, command := range guestcredentials.BaseChecks(data.GuestUser) {
		checks = append(checks, preparationCheck{command.Name, command.Args})
	}
	encoded, err := json.Marshal(struct {
		Schema         int                `json:"Schema"`
		Program        string             `json:"Program"`
		Checks         []preparationCheck `json:"Checks"`
		Data           baseseal.Review    `json:"Data"`
		VerifierSHA256 string             `json:"VerifierSHA256"`
	}{1, builderPreparationProgram, checks, data, verifierSHA256})
	if err != nil {
		return ApplicationInputReview{}, err
	}
	digest := sha256.Sum256(encoded)
	return ApplicationInputReview{Data: data, VerifierSHA256: verifierSHA256, RecipeSHA256: hex.EncodeToString(digest[:])}, nil
}

func (r ApplicationInputReview) Validate() error {
	if r.ContainerPolicy != "" && (!validContainerPolicy(r.ContainerPolicy) || r.StorageSHA256 == "") || r.StorageSHA256 != "" && !artifactDigestPattern.MatchString(r.StorageSHA256) || r.Data.Validate() != nil || !artifactDigestPattern.MatchString(r.VerifierSHA256) || !artifactDigestPattern.MatchString(r.RecipeSHA256) {
		return errors.New("invalid runtime-selected application review")
	}
	return nil
}

// ReviewApplicationStorageRecipe runs inside the pinned binary. Child data
// evidence retains its schema; its parent recipe binds the whole disk contract.
func ReviewApplicationStorageRecipe(data baseseal.Review, verifierSHA256, storageSHA256 string) (ApplicationInputReview, error) {
	review, err := ReviewApplicationRecipe(data, verifierSHA256)
	if err != nil || storageSHA256 == "" {
		return review, err
	}
	if !artifactDigestPattern.MatchString(storageSHA256) {
		return ApplicationInputReview{}, ErrBuilderPreparation
	}
	review.StorageSHA256 = storageSHA256
	review.ContainerPolicy = emptyContainerStoresV2
	review.RecipeSHA256 = sealingDigest(struct{ RecipeSHA256, StorageSHA256, ContainerPolicy string }{review.RecipeSHA256, storageSHA256, review.ContainerPolicy})
	return review, nil
}
