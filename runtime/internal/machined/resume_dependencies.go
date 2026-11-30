package machined

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
)

func (r *Registry) resumeReservations(ctx context.Context, attempts []LaunchAttempt) ([]LaunchAttempt, error) {
	items, err := r.Resumes(ctx)
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if item.Stage == "ready" {
			continue
		}
		for i := range attempts {
			if attempts[i].ID == item.AttemptID && !launchTerminal(attempts[i].Stage) {
				attempts[i].SnapshotReservationBytes = uint64(attempts[i].Plan.Spec.MemoryMiB) << 20
			}
		}
	}
	return attempts, nil
}

// A resumed guest retains its original boot identity and application state. Walk
// the captured lineage to its real activation instead of inventing a new boot.
func (r *Registry) resumeIdentitySource(ctx context.Context, attempt LaunchAttempt) (LaunchAttempt, error) {
	seen := map[string]bool{}
	for attempt.ResumeGenerationID != "" {
		generation := attempt.ResumeGenerationID
		if seen[generation] {
			return attempt, ErrGuestIdentity
		}
		seen[generation] = true
		operation, err := scanResume(r.db.QueryRowContext(ctx, "SELECT "+resumeColumns+" FROM machine_resumes WHERE generation_id=?", generation))
		if err != nil || operation.AttemptID != attempt.ID || operation.MachineID != attempt.MachineID || operation.Stage != "executing" && operation.Stage != "ready" {
			return attempt, errors.Join(ErrGuestIdentity, err)
		}
		suspended, err := r.resumeGeneration(ctx, generation)
		if err != nil {
			return attempt, err
		}
		source := suspended.Source
		if source.MachineID != attempt.MachineID || source.Plan.Root.ID != attempt.Plan.Root.ID || source.Plan.Root.GUID != attempt.Plan.Root.GUID || source.Plan.Spec != attempt.Plan.Spec || !reflect.DeepEqual(source.Plan.StorageLayout, attempt.Plan.StorageLayout) || source.Process.GuestBootID != attempt.Process.GuestBootID {
			return attempt, ErrGuestIdentity
		}
		attempt = source
	}
	return attempt, nil
}

type retainedMemoryStorage struct{ Bytes, PhysicalBytes, Unknown uint64 }

// These are retained file manifests, including consumed generations and mapping
// copies. Their storage does not disappear when the current suspension releases.
// A machine that is not empty counts that machine's files alone.
func (r *Registry) retainedMemory(ctx context.Context, machine string) (retainedMemoryStorage, error) {
	var result retainedMemoryStorage
	rows, err := r.db.QueryContext(ctx, "SELECT "+memoryCaptureColumns+" FROM memory_captures WHERE machine_id NOT IN (SELECT machine_id FROM machine_memory_cleanups WHERE stage='ready') ORDER BY id")
	if err != nil {
		return result, err
	}
	for rows.Next() {
		item, err := scanMemoryCapture(rows)
		if err != nil {
			_ = rows.Close()
			return result, err
		}
		if machine != "" && item.MachineID != machine {
			continue
		}
		if item.Artifacts == nil {
			result.Unknown++
			continue
		}
		memory, state := item.Artifacts.Memory.Bytes, item.Artifacts.State.Bytes
		if memory <= 0 || memory > 1<<50 || state <= 0 || state > 64<<20 {
			_ = rows.Close()
			return result, ErrResume
		}
		result.Bytes += uint64(memory) + uint64(state)
		result.PhysicalBytes += item.Artifacts.Memory.PhysicalBytes + item.Artifacts.State.PhysicalBytes
	}
	err = rows.Err()
	err = errors.Join(err, rows.Close())
	if err != nil {
		return result, err
	}
	cleanups, err := r.MemoryCleanups(ctx)
	if err != nil {
		return result, err
	}
	released := map[string]bool{}
	for _, item := range cleanups {
		if item.Stage == "ready" {
			released[item.MachineID] = true
		}
	}
	resumes, err := r.Resumes(ctx)
	if err != nil {
		return result, err
	}
	for _, item := range resumes {
		if released[item.MachineID] || machine != "" && item.MachineID != machine {
			continue
		}
		if item.Files == nil {
			result.Unknown++
			continue
		}
		memory, state := item.Files.Memory.Bytes, item.Files.State.Bytes
		if memory <= 0 || memory > 1<<50 || state <= 0 || state > 64<<20 {
			return result, ErrResume
		}
		result.Bytes += uint64(memory) + uint64(state)
		result.PhysicalBytes += item.Files.Memory.PhysicalBytes + item.Files.State.PhysicalBytes
	}
	return result, nil
}

func decodeResumeProgress(raw []byte, machine, generation string) (*ResumeOperation, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var item MachineResume
	if json.Unmarshal(raw, &item) != nil || validateResume(item) != nil || item.MachineID != machine || item.GenerationID != generation || item.Stage == "ready" {
		return nil, ErrResume
	}
	return &ResumeOperation{ID: item.ID, Stage: item.Stage, AttemptID: item.AttemptID, ErrorCode: item.ErrorCode, UpdatedAt: item.UpdatedAt}, nil
}
