//go:build !linux

package machined

import "context"

type unsupportedSnapshots struct{}

func newSnapshotHost(string) snapshotHost { return unsupportedSnapshots{} }
func (unsupportedSnapshots) Capture(context.Context, LaunchAttempt, MemoryCapture, []LaunchAttempt) (SnapshotArtifacts, error) {
	return SnapshotArtifacts{}, ErrSuspension
}
func (unsupportedSnapshots) Verify(context.Context, LaunchAttempt, SnapshotArtifacts) error {
	return ErrSuspension
}
func (unsupportedSnapshots) Terminate(context.Context, LaunchAttempt, SnapshotArtifacts) (ProcessRetirementProof, error) {
	return ProcessRetirementProof{}, ErrSuspension
}

func (unsupportedSnapshots) ResumeSource(context.Context, LaunchAttempt) error { return ErrSuspension }
