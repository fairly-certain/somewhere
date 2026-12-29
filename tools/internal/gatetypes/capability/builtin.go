package capability

import (
	"encoding/json"

	"github.com/fairly-certain/somewhere/tools/internal/gatetypes/kernel"
)

// Publisher is the publisher of the bundles this repository builds.
const Publisher = "forge"

// ErrorSchema is the error schema every capability's failures follow, the kernel's typed
// refusal, and its digest.
func ErrorSchema() (kernel.Digest, json.RawMessage) {
	return document(map[string]any{
		"$schema": "https://json-schema.org/draft/2020-12/schema", "$id": "sw:error",
		"type": "object", "required": []string{"code", "reason", "message"},
		"properties": map[string]any{
			"code": map[string]string{"type": "string"}, "reason": map[string]string{"type": "string"},
			"message": map[string]string{"type": "string"}, "hint": map[string]string{"type": "string"},
			"actions": map[string]string{"type": "array"},
		},
	})
}

func document(v any) (kernel.Digest, json.RawMessage) {
	text, _ := json.Marshal(v)
	digest, _ := kernel.DigestOf(json.RawMessage(text))
	return digest, text
}
