package kernel

import (
	"encoding/json"
)

// EvidenceRow is one part of the selected value: its selector, and the value, or a chunk
// of a long string from its byte offset, or one line of a text artifact.
type EvidenceRow struct {
	Selector string          `json:"selector"`
	Value    json.RawMessage `json:"value,omitempty"`
	Offset   *int            `json:"offset,omitempty"`
	Text     *string         `json:"text,omitempty"`
	Line     int             `json:"line,omitempty"`
}
