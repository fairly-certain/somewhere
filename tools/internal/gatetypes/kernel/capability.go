package kernel

import (
	"encoding/json"
	"errors"
)

// Selection is a capability's selection guidance.
type Selection struct {
	UseWhen   string `json:"use_when,omitempty"`
	AvoidWhen string `json:"avoid_when,omitempty"`
}

// Prerequisite is one thing that must hold for a capability to run, as its registration
// states it, and the action that checks or fixes it.
type Prerequisite struct {
	Name   string  `json:"name"`
	Holds  bool    `json:"holds"`
	Detail string  `json:"detail,omitempty"`
	Fix    *Action `json:"fix,omitempty"`
}

// Example is one invocation of a capability: its arguments, the result it returns, and the
// reads an agent makes after it.
type Example struct {
	Arguments map[string]any `json:"arguments"`
	Result    map[string]any `json:"result"`
	Reads     []ViewRead     `json:"reads,omitempty"`
}

// ViewRead is one read an agent makes: a named View with its arguments.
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

// The kernel's own capabilities (kernel.md).
const (
	// ast-grep-ignore: no-capability-literal-go -- home(names): gatetypes copy of kernel capability constant
	CapabilityCancel = "kernel.operation.cancel.v1"
	// ast-grep-ignore: no-capability-literal-go -- home(names): gatetypes copy of kernel capability constant
	CapabilityAnswer = "kernel.operation.answer.v1"
	// ast-grep-ignore: no-capability-literal-go -- home(names): gatetypes copy of kernel capability constant
	CapabilityTrigger = "kernel.operation.trigger.v1"
	// ast-grep-ignore: no-capability-literal-go -- home(names): gatetypes copy of kernel capability constant
	CapabilityResolve = "kernel.resource.resolve.v1"
	// ast-grep-ignore: no-capability-literal-go -- home(names): gatetypes copy of kernel capability constant
	CapabilityNote = "kernel.operation.note.v1"
)

// maxAnswerCode is the longest one-time code an answer may carry.
const maxAnswerCode = 512

// maxNoteText is the longest note text, in bytes, well inside one entry.
const maxNoteText = 2048

// SecretNone is the secret path carrying no secret.
const SecretNone = "none"

var kernelArguments = map[string]struct {
	properties map[string]any
	required   []string
}{
	CapabilityAnswer: {map[string]any{
		"reply": map[string]any{"type": "string", "enum": []string{string(ReplyOnce), string(ReplyAlways), string(ReplyReject)}},
		"code":  map[string]any{"type": "string", "minLength": 1, "maxLength": maxAnswerCode},
	}, nil},
	CapabilityNote: {map[string]any{
		"text":     map[string]any{"type": "string", "minLength": 1, "maxLength": maxNoteText},
		"revision": map[string]any{"type": "integer", "minimum": 0},
	}, []string{"text", "revision"}},
}

// KernelSchema is a kernel capability's input schema document and its digest.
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
