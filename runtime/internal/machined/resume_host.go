package machined

import (
	"context"
	"errors"
)

var ErrResume = errors.New("saved machine restoration is incomplete; retained disk and RAM must not be cold-started or re-executed")

type ResumeFiles struct {
	GenerationID string       `json:"generation_id" yaml:"generation_id"`
	AttemptID    string       `json:"attempt_id" yaml:"attempt_id"`
	Memory       SnapshotFile `json:"memory" yaml:"memory"`
	State        SnapshotFile `json:"state" yaml:"state"`
}

type resumeVMM struct {
	State   string
	Process LaunchObservation
}

type resumeHost interface {
	Preflight(context.Context, LaunchAttempt, SavedGeneration, LaunchAttempt, []LaunchAttempt) error
	PrepareFiles(context.Context, SavedGeneration, LaunchAttempt) (ResumeFiles, error)
	Inspect(context.Context, LaunchAttempt) (resumeVMM, error)
	LoadPaused(context.Context, SavedGeneration, LaunchAttempt, ResumeFiles) error
	Run(context.Context, LaunchAttempt) error
	SyncClock(context.Context, LaunchAttempt) (ResumeClock, error)
}

func validateResumeFiles(files ResumeFiles, generation SavedGeneration, attempt string) error {
	if validateResumeFileManifest(files) != nil || files.GenerationID != generation.ID || files.AttemptID != attempt || !importIDPattern.MatchString(attempt) {
		return ErrResume
	}
	for _, pair := range [][2]SnapshotFile{{files.Memory, generation.Artifacts.Memory}, {files.State, generation.Artifacts.State}} {
		got, want := pair[0], pair[1]
		if got.SHA256 != want.SHA256 || got.Bytes != want.Bytes || got.Inode == 0 || got.PhysicalBytes > 1<<50 {
			return ErrResume
		}
	}
	return nil
}

func validateResumeFileManifest(files ResumeFiles) error {
	if !importIDPattern.MatchString(files.GenerationID) || !importIDPattern.MatchString(files.AttemptID) {
		return ErrResume
	}
	for _, file := range []SnapshotFile{files.Memory, files.State} {
		if !artifactDigestPattern.MatchString(file.SHA256) || file.Bytes <= 0 || file.Bytes > 1<<50 || file.PhysicalBytes > 1<<50 || file.Inode == 0 {
			return ErrResume
		}
	}
	if files.State.Bytes > 64<<20 {
		return ErrResume
	}
	return nil
}
