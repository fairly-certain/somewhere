package machined

import (
	"context"
	"errors"
	"regexp"
	"strconv"
)

// ExitStatus retains systemd's process outcome, not an application or filesystem
// consistency certificate. Missing evidence is never equivalent to exit zero.
type ExitStatus struct {
	AttemptID    string `json:"attempt_id" yaml:"attempt_id"`
	MachineID    string `json:"machine_id" yaml:"machine_id"`
	Available    bool   `json:"available" yaml:"available"`
	HostBootID   string `json:"host_boot_id,omitempty" yaml:"host_boot_id,omitempty"`
	InvocationID string `json:"invocation_id,omitempty" yaml:"invocation_id,omitempty"`
	Result       string `json:"result,omitempty" yaml:"result,omitempty"`
	Code         string `json:"code,omitempty" yaml:"code,omitempty"`
	Status       string `json:"status,omitempty" yaml:"status,omitempty"`
}

var exitResultPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
var exitSignalPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]{0,31}$`)

func validExitNumber(status string) bool {
	value, err := strconv.ParseUint(status, 10, 8)
	return err == nil && strconv.FormatUint(value, 10) == status
}

func exitCaptureCommand(directory, supervisor, id string) string {
	return supervisor + " internal vmm-exit --state-dir " + directory + " " + id
}

func validateExitStatus(item ExitStatus) error {
	if !item.Available || !importIDPattern.MatchString(item.AttemptID) || !importIDPattern.MatchString(item.MachineID) || !bootIDPattern.MatchString(item.HostBootID) || !importIDPattern.MatchString(item.InvocationID) || !exitResultPattern.MatchString(item.Result) {
		return ErrLaunchConflict
	}
	switch item.Code {
	case "":
		if item.Status != "" {
			return ErrLaunchConflict
		}
	case "exited":
		if !validExitNumber(item.Status) {
			return ErrLaunchConflict
		}
	case "killed", "dumped":
		if !exitSignalPattern.MatchString(item.Status) && !validExitNumber(item.Status) {
			return ErrLaunchConflict
		}
	default:
		return ErrLaunchConflict
	}
	return nil
}

func (r *Registry) ExitStatus(ctx context.Context, id string) (ExitStatus, error) {
	if !importIDPattern.MatchString(id) {
		return ExitStatus{}, ErrLaunchConflict
	}
	attempt, err := r.launchAttempt(ctx, id)
	if err != nil {
		return ExitStatus{}, err
	}
	result, err := r.launcher.ExitStatus(ctx, attempt)
	if err != nil {
		return ExitStatus{}, errors.Join(ErrLaunchUnavailable, err)
	}
	return result, nil
}
