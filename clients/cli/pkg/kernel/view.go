package kernel

import (
	"encoding/json"
)

// CoverageStatus is what happened when a source was read.
type CoverageStatus string

// The coverage statuses (fixtures decision 6).
const (
	CoverageChecked     CoverageStatus = "checked"
	CoverageUnchecked   CoverageStatus = "unchecked"
	CoverageUnsupported CoverageStatus = "unsupported"
	CoverageUnavailable CoverageStatus = "unavailable"
)

// Freshness is how old a source's or a row's value is.
type Freshness string

// The freshness values (fixtures decision 6).
const (
	FreshnessCurrent Freshness = "current"
	FreshnessStale   Freshness = "stale"
	FreshnessUnknown Freshness = "unknown"
)

// CanonicalSize is the length of v's RFC 8785 canonical JSON, the measure a View budget
// counts, measured without building the canonical form (canonicalLength). A
// json.RawMessage is measured as it is, since it is already JSON text.
func CanonicalSize(v any) (int, error) {
	if raw, ok := v.(json.RawMessage); ok {
		if raw == nil {
			return len("null"), nil
		}
		return canonicalLength(raw)
	}
	text, err := json.Marshal(v)
	if err != nil {
		return 0, err
	}
	return canonicalLength(text)
}
