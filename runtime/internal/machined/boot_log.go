package machined

import (
	"context"
	"database/sql"
	"errors"
)

// Retain a bounded prefix and one extra byte to establish truncation exactly.
const bootLogLimit = 1 << 20

// BootLog is an explicit private read. Payloads never enter observations or
// lifecycle records. JSON encodes Data as base64, preserving arbitrary bytes.
type BootLog struct {
	AttemptID    string `json:"attempt_id" yaml:"attempt_id"`
	MachineID    string `json:"machine_id" yaml:"machine_id"`
	Available    bool   `json:"available" yaml:"available"`
	LimitBytes   int    `json:"limit_bytes" yaml:"limit_bytes"`
	Truncated    bool   `json:"truncated" yaml:"truncated"`
	CaptureState string `json:"capture_state" yaml:"capture_state"`
	Data         []byte `json:"data" yaml:"data"`
}

func (r *Registry) BootLog(ctx context.Context, id string) (BootLog, error) {
	if !importIDPattern.MatchString(id) {
		return BootLog{}, ErrLaunchConflict
	}
	attempt, err := scanLaunch(r.db.QueryRowContext(ctx, "SELECT "+launchColumns+" FROM launch_attempts WHERE id=?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return BootLog{}, ErrMachineNotFound
	}
	if err != nil {
		return BootLog{}, err
	}
	return r.launcher.BootLog(ctx, attempt)
}
