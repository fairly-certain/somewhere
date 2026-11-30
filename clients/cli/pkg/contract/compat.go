package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// SyncCommand is the CLI command a user runs to align somewhere and swd builds.
const SyncCommand = "sw admin update"

// SkewDirection classifies the relationship between the client's supported contract
// version range and the daemon's advertised API range.
type SkewDirection string

const (
	SkewAligned      SkewDirection = "aligned"
	SkewDaemonAhead  SkewDirection = "daemon_ahead"
	SkewDaemonBehind SkewDirection = "daemon_behind"
	SkewIncompatible SkewDirection = "incompatible"
)

// APIRange is the inclusive contract version range advertised by a daemon row.
type APIRange struct {
	Min int `json:"min"`
	Max int `json:"max"`
}

// VersionSkew describes the compatibility status between a client and forged.
type VersionSkew struct {
	Direction   SkewDirection `json:"direction"`
	ClientMin   int           `json:"client_min"`
	ClientMax   int           `json:"client_max"`
	DaemonMin   *int          `json:"daemon_min,omitempty"`
	DaemonMax   *int          `json:"daemon_max,omitempty"`
	Detail      string        `json:"detail"`
	SyncCommand string        `json:"sync_command,omitempty"`
}

// AssessCurrentDaemonSkew evaluates version skew for a client speaking ContractVersionV9.
func AssessCurrentDaemonSkew(api *APIRange) VersionSkew {
	v := int(ContractVersionV9)
	return AssessDaemonSkew(v, v, api)
}

// AssessDaemonSkew compares an inclusive client contract range [clientMin, clientMax]
// against a daemon's optional APIRange.
func AssessDaemonSkew(clientMin, clientMax int, api *APIRange) VersionSkew {
	if api == nil {
		return VersionSkew{
			Direction: SkewAligned,
			ClientMin: clientMin,
			ClientMax: clientMax,
			Detail:    fmt.Sprintf("forged reported no API version range; assuming aligned with client v%d..=v%d", clientMin, clientMax),
		}
	}

	dMin, dMax := api.Min, api.Max
	if clientMin > clientMax || dMin > dMax || dMax < clientMin || dMin > clientMax {
		return VersionSkew{
			Direction:   SkewIncompatible,
			ClientMin:   clientMin,
			ClientMax:   clientMax,
			DaemonMin:   &dMin,
			DaemonMax:   &dMax,
			Detail:      fmt.Sprintf("forged API v%d..=v%d does not overlap client v%d..=v%d; run `%s` to sync", dMin, dMax, clientMin, clientMax, SyncCommand),
			SyncCommand: SyncCommand,
		}
	}

	if dMax > clientMax {
		return VersionSkew{
			Direction:   SkewDaemonAhead,
			ClientMin:   clientMin,
			ClientMax:   clientMax,
			DaemonMin:   &dMin,
			DaemonMax:   &dMax,
			Detail:      fmt.Sprintf("forged supports API v%d..=v%d (newer than client v%d..=v%d); continuing on shared contract — run `%s` to sync", dMin, dMax, clientMin, clientMax, SyncCommand),
			SyncCommand: SyncCommand,
		}
	}

	if dMax < clientMax {
		return VersionSkew{
			Direction:   SkewDaemonBehind,
			ClientMin:   clientMin,
			ClientMax:   clientMax,
			DaemonMin:   &dMin,
			DaemonMax:   &dMax,
			Detail:      fmt.Sprintf("forged supports API v%d..=v%d (older than client v%d..=v%d); continuing on shared contract — run `%s` to sync", dMin, dMax, clientMin, clientMax, SyncCommand),
			SyncCommand: SyncCommand,
		}
	}

	return VersionSkew{
		Direction: SkewAligned,
		ClientMin: clientMin,
		ClientMax: clientMax,
		DaemonMin: &dMin,
		DaemonMax: &dMax,
		Detail:    fmt.Sprintf("client API v%d..=v%d is aligned with forged API v%d..=v%d", clientMin, clientMax, dMin, dMax),
	}
}

// DecodeViewRowsLenient decodes each View row into T, skipping unreadable or unknown-format
// rows with per-row warning details rather than failing the entire View.
func DecodeViewRowsLenient[T any](rawRows []json.RawMessage) (rows []T, skipped int, warnings []string) {
	for i, raw := range rawRows {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			skipped++
			warnings = append(warnings, fmt.Sprintf("row %d: skipped empty or null row", i))
			continue
		}
		var row T
		if err := json.Unmarshal(trimmed, &row); err != nil {
			skipped++
			warnings = append(warnings, fmt.Sprintf("row %d: %v", i, err))
			continue
		}
		rows = append(rows, row)
	}
	return rows, skipped, warnings
}
