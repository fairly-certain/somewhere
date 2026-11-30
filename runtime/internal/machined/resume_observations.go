package machined

import (
	"context"
)

func (r *Registry) observeResume(ctx context.Context, input machineObservationInput, result MachineObservation) MachineObservation {
	progress := input.resume
	attempt := input.attempt
	result.Desired, result.State, result.Reason = "running", "resuming", "resume-"+progress.Stage
	if attempt == nil || attempt.ID != progress.AttemptID {
		result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-attempt-missing"
		return result
	}
	if progress.Stage == "planned" || progress.Stage == "prepared" {
		return result
	}
	ctx, cancel := context.WithTimeout(ctx, observationProbeTimeout)
	defer cancel()
	observation, err := r.restorer.Inspect(ctx, *attempt)
	if err != nil {
		result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-inspection-unavailable"
		return result
	}
	result.Source = "live"
	result.MemoryCurrentBytes = observation.Process.MemoryCurrentBytes
	switch observation.State {
	case "pending":
		result.PhysicalState = "unknown"
	case "Not started":
		result.PhysicalState = "unconfigured"
	case "Paused":
		result.PhysicalState = "paused"
	case "inactive":
		result.PhysicalState = "stopped"
		if progress.Stage != "activating" {
			result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-process-inactive"
		}
	case "Running":
		if progress.Stage != "executing" {
			result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-execution-not-granted"
			return result
		}
		actual, err := r.launcher.Observe(ctx, *attempt)
		if err != nil || actual.PID != attempt.Process.PID || actual.InvocationID != attempt.Process.InvocationID || actual.GuestBootID != "" && actual.GuestBootID != attempt.Process.GuestBootID {
			result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-process-identity-changed"
			return result
		}
		result.ControlReady, result.GuestVersion, result.MemoryCurrentBytes, result.PhysicalState = actual.ControlReady, actual.GuestVersion, actual.MemoryCurrentBytes, "running"
	default:
		result.State, result.Source, result.Reason = "unknown", "unavailable", "resume-state-unavailable"
	}
	return result
}
