package kernel

import "reflect"

// Subject names one member of the Generation tuple. The kernel's daemon subject is
// daemon_epoch and its schema subject is the pair schema_in and schema_out (fixtures
// decision 4).
type Subject string

// The Generation subjects, spelled as the Generations object spells them.
const (
	SubjectRegistry      Subject = "registry"
	SubjectRunRegistry   Subject = "run_registry"
	SubjectBundle        Subject = "bundle"
	SubjectSchemaIn      Subject = "schema_in"
	SubjectSchemaOut     Subject = "schema_out"
	SubjectConfiguration Subject = "configuration"
	SubjectResource      Subject = "resource"
	SubjectDaemonEpoch   Subject = "daemon_epoch"
	SubjectContract      Subject = "contract"
	SubjectProjection    Subject = "projection"
	SubjectBuild         Subject = "build"
	SubjectProtocol      Subject = "protocol"
	SubjectPolicy        Subject = "policy"
	SubjectPrompt        Subject = "prompt"
	SubjectModel         Subject = "model"
)

// Generations is the tuple an Operation pins at acceptance and a Decision pins beside
// it. Integers are monotonic per subject; digests and strings identify content. A nil
// member was not read. build and protocol are pinned by each epoch's lifetime Operation.
type Generations struct {
	Registry      *int64            `json:"registry,omitempty"`
	RunRegistry   *int64            `json:"run_registry,omitempty"`
	Bundle        *string           `json:"bundle,omitempty"`
	SchemaIn      *Digest           `json:"schema_in,omitempty"`
	SchemaOut     *Digest           `json:"schema_out,omitempty"`
	Configuration *int64            `json:"configuration,omitempty"`
	Resource      *int64            `json:"resource,omitempty"`
	DaemonEpoch   *int64            `json:"daemon_epoch,omitempty"`
	Contract      *int64            `json:"contract,omitempty"`
	Projection    *Digest           `json:"projection,omitempty"`
	Build         *string           `json:"build,omitempty"`
	Protocol      map[string]string `json:"protocol,omitempty"`
	Policy        *Digest           `json:"policy,omitempty"`
	Prompt        *Digest           `json:"prompt,omitempty"`
	Model         *string           `json:"model,omitempty"`
}

// Value returns the subject's value with its pointer removed, and whether it was read.
func (g Generations) Value(subject Subject) (any, bool) {
	var value any
	switch subject {
	case SubjectRegistry:
		value = g.Registry
	case SubjectRunRegistry:
		value = g.RunRegistry
	case SubjectBundle:
		value = g.Bundle
	case SubjectSchemaIn:
		value = g.SchemaIn
	case SubjectSchemaOut:
		value = g.SchemaOut
	case SubjectConfiguration:
		value = g.Configuration
	case SubjectResource:
		value = g.Resource
	case SubjectDaemonEpoch:
		value = g.DaemonEpoch
	case SubjectContract:
		value = g.Contract
	case SubjectProjection:
		value = g.Projection
	case SubjectBuild:
		value = g.Build
	case SubjectProtocol:
		if g.Protocol == nil {
			return nil, false
		}
		return g.Protocol, true
	case SubjectPolicy:
		value = g.Policy
	case SubjectPrompt:
		value = g.Prompt
	case SubjectModel:
		value = g.Model
	default:
		return nil, false
	}
	pointer := reflect.ValueOf(value)
	if pointer.IsNil() {
		return nil, false
	}
	return pointer.Elem().Interface(), true
}

// Precondition is "Generation equals": the caller read Expected for Subject of ID and
// acts only if it is still current.
type Precondition struct {
	Subject  Subject
	ID       string
	Expected any
}

// Require checks every precondition against the current tuple, in order. The first that
// no longer holds is refused as stale-generation with subject, id, expected and current.
// A subject the current tuple does not carry is refused too: nothing confirms it.
func (g Generations) Require(preconditions ...Precondition) error {
	for _, p := range preconditions {
		current, ok := g.Value(p.Subject)
		if ok && reflect.DeepEqual(current, p.Expected) {
			continue
		}
		err := refuse(CodeStaleGeneration, "SW_PRECONDITION_GENERATION",
			"%s %s changed from %v to %v", p.Subject, p.ID, p.Expected, current)
		err.Generation = &GenerationMismatch{Subject: p.Subject, ID: p.ID, Expected: p.Expected, Current: current}
		return err
	}
	return nil
}
