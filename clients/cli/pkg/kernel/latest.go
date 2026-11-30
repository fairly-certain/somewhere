package kernel

import (
	"bytes"
	"encoding/json"
	"time"
)

// LatestRow is one key's newest value, the previous distinct value (null on the first
// fold), how many times the value changed and how many reads returned it, when the newest
// read was observed and received, when the previous value was last observed, and the row's
// freshness against the clock. ChangedAt is when the read that first returned the current
// value was received: a notification's alert time, which a read returning the same value
// again leaves alone. A View row does not carry it.
type LatestRow struct {
	Key                string          `json:"key"`
	Source             string          `json:"source"`
	Current            json.RawMessage `json:"current"`
	Previous           json.RawMessage `json:"previous"`
	Changes            int             `json:"changes"`
	Runs               int             `json:"runs"`
	ObservedAt         time.Time       `json:"observed_at"`
	ReceivedAt         time.Time       `json:"received_at"`
	PreviousObservedAt *time.Time      `json:"previous_observed_at,omitempty"`
	Freshness          Freshness       `json:"freshness"`
	ChangedAt          time.Time       `json:"-"`
}

// CanonicalSize is the length of the row's canonical JSON.
func (r LatestRow) CanonicalSize() (int, error) { return CanonicalSize(r) }

// Unknown reports a row whose newest value is null or whose age cannot be told.
func (r LatestRow) Unknown() bool {
	return r.Freshness == FreshnessUnknown || bytes.Equal(bytes.TrimSpace(r.Current), []byte("null"))
}
