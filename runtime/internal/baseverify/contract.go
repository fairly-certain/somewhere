// Package baseverify defines the fixed application clone inspection contract.
// Original source approvals and current clone identities remain separate.
package baseverify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/fairly-certain/somewhere/runtime/internal/baseseal"
	"reflect"
	"regexp"
	"time"
)

var idPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var ErrInspection = errors.New("application clone inspection is incomplete; retain its boot reservation and original source approval")

type Binding struct {
	Storage        *Storage          `json:"storage,omitempty" yaml:"storage,omitempty"`
	Current        baseseal.Binding  `json:"current" yaml:"current"`
	StepID         string            `json:"step_id" yaml:"step_id"`
	PlanID         string            `json:"plan_id" yaml:"plan_id"`
	GenerationID   string            `json:"generation_id" yaml:"generation_id"`
	Name           string            `json:"name" yaml:"name"`
	GuestMachineID string            `json:"guest_machine_id" yaml:"guest_machine_id"`
	PublicKeys     map[string]string `json:"public_keys" yaml:"public_keys"`
	RecipeSHA256   string            `json:"recipe_sha256" yaml:"recipe_sha256"`
}
type Recipe struct {
	ToolsSHA256    string          `json:"tools_sha256" yaml:"tools_sha256"`
	Data           baseseal.Review `json:"data" yaml:"data"`
	InputsSHA256   string          `json:"inputs_sha256" yaml:"inputs_sha256"`
	VerifierSHA256 string          `json:"verifier_sha256" yaml:"verifier_sha256"`
	RecipeSHA256   string          `json:"recipe_sha256" yaml:"recipe_sha256"`
}
type Envelope struct {
	Binding Binding         `json:"binding" yaml:"binding"`
	Inputs  baseseal.Inputs `json:"inputs" yaml:"inputs"`
	Recipe  Recipe          `json:"recipe" yaml:"recipe"`
}
type Receipt struct {
	Schema           int       `json:"schema" yaml:"schema"`
	Binding          Binding   `json:"binding" yaml:"binding"`
	InputsSHA256     string    `json:"inputs_sha256" yaml:"inputs_sha256"`
	DataPlanSHA256   string    `json:"data_plan_sha256" yaml:"data_plan_sha256"`
	DataResultSHA256 string    `json:"data_result_sha256" yaml:"data_result_sha256"`
	LocalVersion     string    `json:"local_version" yaml:"local_version"`
	ToolsSHA256      string    `json:"tools_sha256" yaml:"tools_sha256"`
	CheckedAt        time.Time `json:"checked_at" yaml:"checked_at"`
}

func (b Binding) Validate() error {
	if b.Storage.Validate() != nil || b.Current.Validate() != nil || !idPattern.MatchString(b.StepID) || !idPattern.MatchString(b.PlanID) || !idPattern.MatchString(b.GenerationID) || !namePattern.MatchString(b.Name) || !idPattern.MatchString(b.GuestMachineID) || !digestPattern.MatchString(b.RecipeSHA256) || len(b.PublicKeys) != 3 {
		return ErrInspection
	}
	for _, k := range []string{"rsa", "ecdsa", "ed25519"} {
		if !digestPattern.MatchString(b.PublicKeys[k]) {
			return ErrInspection
		}
	}
	return nil
}
func (r Recipe) Validate() error {
	if r.Data.Validate() != nil || !digestPattern.MatchString(r.ToolsSHA256) || !digestPattern.MatchString(r.InputsSHA256) || !digestPattern.MatchString(r.VerifierSHA256) || !digestPattern.MatchString(r.RecipeSHA256) {
		return ErrInspection
	}
	if r.RecipeSHA256 != recipeDigest(r) {
		return ErrInspection
	}
	return nil
}

// NewRecipe binds the metadata review to one executable without claiming that
// its guest effects have run. Schema 1 uses this stable digest representation.
func NewRecipe(data baseseal.Review, inputs, tools, verifier string) (Recipe, error) {
	r := Recipe{Data: data, InputsSHA256: inputs, ToolsSHA256: tools, VerifierSHA256: verifier}
	r.RecipeSHA256 = recipeDigest(r)
	return r, r.Validate()
}
func recipeDigest(r Recipe) string {
	raw, _ := json.Marshal(struct {
		Schema         int             `json:"schema"`
		Kind           string          `json:"kind"`
		Data           baseseal.Review `json:"data"`
		InputsSHA256   string          `json:"inputs_sha256"`
		ToolsSHA256    string          `json:"tools_sha256"`
		VerifierSHA256 string          `json:"verifier_sha256"`
	}{1, "initial-clone-inspection", r.Data, r.InputsSHA256, r.ToolsSHA256, r.VerifierSHA256})
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}
func (e Envelope) Validate() error {
	b, r := e.Binding, e.Recipe
	if b.Validate() != nil || r.Validate() != nil || e.Inputs.Validate() != nil || e.Inputs.SHA256 != b.Current.SealingSHA256 || r.Data.SealingSHA256 != e.Inputs.SHA256 || r.Data.GuestUser != b.Current.GuestUser || r.VerifierSHA256 != b.Current.VerifierSHA256 || r.RecipeSHA256 != b.RecipeSHA256 || r.Data.MachineID == b.Current.MachineID || r.Data.RootID == b.Current.RootID || r.Data.RootGUID == b.Current.RootGUID || r.Data.GuestMachineID == b.GuestMachineID {
		return ErrInspection
	}
	return nil
}
func (r Receipt) Validate(e Envelope) error {
	if e.Validate() != nil || r.Schema != 1 || !equalBinding(r.Binding, e.Binding) || r.InputsSHA256 != e.Recipe.InputsSHA256 || r.DataPlanSHA256 != e.Recipe.Data.DataPlanSHA256 || r.DataResultSHA256 != e.Recipe.Data.DataResultSHA256 || r.LocalVersion != e.Recipe.Data.LocalVersion || r.ToolsSHA256 != e.Recipe.ToolsSHA256 || r.CheckedAt.IsZero() {
		return ErrInspection
	}
	return nil
}
func equalBinding(a, b Binding) bool {
	if !reflect.DeepEqual(a.Storage, b.Storage) || a.Current != b.Current || a.StepID != b.StepID || a.PlanID != b.PlanID || a.GenerationID != b.GenerationID || a.Name != b.Name || a.GuestMachineID != b.GuestMachineID || a.RecipeSHA256 != b.RecipeSHA256 || len(a.PublicKeys) != len(b.PublicKeys) {
		return false
	}
	for k, v := range a.PublicKeys {
		if b.PublicKeys[k] != v {
			return false
		}
	}
	return true
}
