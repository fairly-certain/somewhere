package kernel

import (
	"encoding/json"
	"errors"
	"strings"
)

// Selection is a capability's selection guidance.
type Selection struct {
	UseWhen   string `json:"use_when,omitempty"`
	AvoidWhen string `json:"avoid_when,omitempty"`
}

// Prerequisite is one thing that must hold for a capability to run, as its registration
// states it, and the action that checks or fixes it: a View to read first, or an Operation
// to run, the contract's ErrorAction.
type Prerequisite struct {
	Name   string  `json:"name"`
	Holds  bool    `json:"holds"`
	Detail string  `json:"detail,omitempty"`
	Fix    *Action `json:"fix,omitempty"`
}

// Example is one invocation of a capability: its arguments, the result it returns, and the
// reads an agent makes after it, the View the result is folded into and the evidence it
// references, which is where a domain read's answer is.
type Example struct {
	Arguments map[string]any `json:"arguments"`
	Result    map[string]any `json:"result"`
	Reads     []ViewRead     `json:"reads,omitempty"`
}

// ViewRead is one read an agent makes: a named View with its arguments, or, as View
// evidence, one evidence reference at the selector its arguments name, the reference being
// the one the call's result links.
type ViewRead struct {
	View      string            `json:"view"`
	Arguments map[string]string `json:"arguments,omitempty"`
}

// WhenBusy is what a capability does with a steer or queue Intent while it runs.
type WhenBusy string

// The when_busy values.
const (
	WhenBusySteer  WhenBusy = "steer"
	WhenBusyQueue  WhenBusy = "queue"
	WhenBusyReject WhenBusy = "reject"
)

// ErrOutcomeUnknown is a provider's report that an effect ran or may have run and no
// receipt arrived.
var ErrOutcomeUnknown = errors.New("the effect may have happened and no receipt arrived")

// The kernel's own capabilities (kernel.md). Cancel, answer and give-way are Operation
// Intents (fixtures decision 17): give-way is posted to the current epoch's lifetime
// Operation. Undo goes to a settled Operation whose capability declares a compensation;
// migrate and abandon go to an Operation in flight; trigger goes to a recurring Operation
// and schedules its next read early; steer and queue go to a running Operation.
const (
	CapabilityCancel  = "kernel.operation.cancel.v1"
	CapabilityAnswer  = "kernel.operation.answer.v1"
	CapabilityUndo    = "kernel.operation.undo.v1"
	CapabilityMigrate = "kernel.operation.migrate.v1"
	CapabilityAbandon = "kernel.operation.abandon.v1"
	CapabilityGiveWay = "kernel.operation.give-way.v1"
	CapabilityTrigger = "kernel.operation.trigger.v1"
)

// CapabilityResolve is a person's resolution of an Operation a resource's owner owns that
// ended unknown, sent to the owner the ownership View names: observe_again,
// retry_under_original_attempt or release_with_absence, with the evidence it rests on.
const CapabilityResolve = "kernel.resource.resolve.v1"

// kernelArguments are the members each kernel capability's arguments may hold, by JSON
// type, and the ones they must: the daemon a give-way names. An answer to an ask carries
// its reply (once, always or reject); an answer to an interaction carries the one-time code
// its secret path sends once, or nothing, so neither member is required
// by the schema and the kernel checks which one the waiting Operation takes. An undo may
// name the Operation it undoes, which the route already names. A migrate names the target
// Generation, and an abandon the consequence it records. A steer and a queue carry the
// argument members they replace. A cancel takes none.
var kernelArguments = map[string]struct {
	properties map[string]any
	required   []string
}{
	CapabilityAnswer: {map[string]any{
		"reply": map[string]any{"type": "string", "enum": []string{string(ReplyOnce), string(ReplyAlways), string(ReplyReject)}},
		"code":  map[string]any{"type": "string", "minLength": 1, "maxLength": maxAnswerCode},
	}, nil},
	CapabilityGiveWay: {map[string]any{"daemon": map[string]any{"type": "string"}}, []string{"daemon"}},
	CapabilityUndo:    {map[string]any{"operation": map[string]any{"type": "string"}}, nil},
	CapabilityMigrate: {map[string]any{"to": map[string]any{"type": "object"}}, []string{"to"}},
	CapabilityAbandon: {map[string]any{"consequence": map[string]any{"type": "string", "minLength": 1}}, []string{"consequence"}},
	CapabilitySteer:   {steerArguments, []string{"arguments"}},
	CapabilityQueue:   {steerArguments, []string{"arguments"}},
	CapabilityGrant: {map[string]any{
		"run":     map[string]any{"type": "string", "pattern": "^agent:[^/]+/.+$"},
		"ceiling": map[string]any{"type": "string", "minLength": 1},
		"expires": map[string]any{"type": "string", "format": "date-time"},
	}, []string{"run", "ceiling", "expires"}},
	CapabilityNote: {map[string]any{
		"text":     map[string]any{"type": "string", "minLength": 1, "maxLength": maxNoteText},
		"revision": map[string]any{"type": "integer", "minimum": 0},
	}, []string{"text", "revision"}},
	CapabilityApprovalSave: {map[string]any{
		"operation": map[string]any{"type": "string", "minLength": 1},
		"answer":    map[string]any{"type": "string", "minLength": 1},
		"pattern": map[string]any{"type": "object", "required": []string{"action", "principal", "scope"}, "properties": map[string]any{
			"action": map[string]any{"type": "string", "minLength": 1}, "principal": map[string]any{"type": "string", "minLength": 1},
			"resources": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"scope":     map[string]any{"type": "string", "enum": []string{string(LayerUser), string(LayerWorkspace)}},
		}},
	}, []string{"operation", "answer", "pattern"}},
	CapabilityLoaded: {map[string]any{
		"capabilities": map[string]any{"type": "array", "minItems": 1, "maxItems": maxLoaded, "items": map[string]any{
			"type": "object", "required": []string{"capability", "schema"},
			"properties": map[string]any{"capability": map[string]any{"type": "string"}, "schema": map[string]any{"type": "string"}},
		}},
	}, []string{"capabilities"}},
}

// KernelSchema is a kernel capability's input schema document and its digest, the
// schema_in its registry row names and GET /v1/schemas/{digest} serves. The document names
// the capability, so no two kernel capabilities share a digest.
func KernelSchema(id string) (Digest, json.RawMessage) {
	arguments := kernelArguments[id]
	properties, required := arguments.properties, arguments.required
	if properties == nil {
		properties = map[string]any{}
	}
	if required == nil {
		required = []string{}
	}
	text, _ := json.Marshal(map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "sw:" + id + "/in",
		"capability": id, "type": "object", "properties": properties, "required": required,
	})
	digest, _ := DigestOf(json.RawMessage(text))
	return digest, text
}

// CapabilityApprovalSave is kernel.approval.save.v1: the saved approval an "always" reply
// to an ask adds (kernel.md, Decision), an Operation of its own.
const CapabilityApprovalSave = "kernel.approval.save.v1"

// CapabilityGrant grants a delegation to an agent run.
const CapabilityGrant = "kernel.delegation.grant.v1"

// The secret paths (fixtures decision 9).
const (
	SecretNone = "none"
)

// maxAnswerCode is the longest one-time code an answer may carry.
const maxAnswerCode = 512

// The note Intents.
const (
	CapabilityNote   = "kernel.operation.note.v1"
	CapabilityLoaded = "kernel.agent.loaded.v1"
)

// maxNoteText is the longest note text, in bytes, well inside one entry.
const maxNoteText = 2048

// maxLoaded is the most capabilities one loaded record lists.
const maxLoaded = 32

// The steer and queue Intents (fixtures decision 17).
const (
	CapabilitySteer = "kernel.operation.steer.v1"
	CapabilityQueue = "kernel.operation.queue.v1"
)

// steerArguments is the input schema's properties of a steer and a queue: the argument
// members to replace, at least one.
var steerArguments = map[string]any{
	"arguments": map[string]any{"type": "object", "minProperties": 1, "additionalProperties": true},
}

// The export formats and their adapter revisions.
const (
	FormatATIF     = "atif"
	FormatOTLPJSON = "otlp-json"
)

// StepSlug formats a step name as a lower-case hyphen-separated capability or subject segment.
func StepSlug(name string) string {
	var b strings.Builder
	hyphen := false
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9' && b.Len() > 0:
			if hyphen && b.Len() > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r)
			hyphen = false
		default:
			hyphen = true
		}
	}
	return b.String()
}
