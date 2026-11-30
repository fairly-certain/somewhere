//go:build !linux

package machined

import "context"

type unavailableResume struct{}

func newResumeHost(string) resumeHost { return unavailableResume{} }
func (unavailableResume) Preflight(context.Context, LaunchAttempt, SavedGeneration, LaunchAttempt, []LaunchAttempt) error {
	return ErrResume
}
func (unavailableResume) PrepareFiles(context.Context, SavedGeneration, LaunchAttempt) (ResumeFiles, error) {
	return ResumeFiles{}, ErrResume
}
func (unavailableResume) Inspect(context.Context, LaunchAttempt) (resumeVMM, error) {
	return resumeVMM{}, ErrResume
}
func (unavailableResume) LoadPaused(context.Context, SavedGeneration, LaunchAttempt, ResumeFiles) error {
	return ErrResume
}
func (unavailableResume) Run(context.Context, LaunchAttempt) error { return ErrResume }

func (unavailableResume) SyncClock(context.Context, LaunchAttempt) (ResumeClock, error) {
	return ResumeClock{}, ErrResume
}
