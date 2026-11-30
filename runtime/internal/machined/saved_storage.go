package machined

import "reflect"

const multiDiskLifecycleCapability = "multi-disk-lifecycle"

func (g SavedGeneration) checkpointRequestID() string {
	if g.Disks != nil {
		return g.Disks.RequestID
	}
	return g.Checkpoint.RequestID
}
func validateSavedStorage(g SavedGeneration) error {
	if g.Disks == nil {
		if g.Artifacts.Format != 1 || validateCheckpoint(g.Checkpoint) != nil || g.Checkpoint.Stage != "ready" || g.Checkpoint.Machine != g.Machine {
			return ErrSuspension
		}
		return nil
	}
	if g.Checkpoint != (RootCheckpoint{}) || validateDiskGeneration(*g.Disks) != nil || g.Disks.Stage != "ready" || g.Disks.SuspensionID != g.ID || g.Disks.Machine != g.Machine || g.Artifacts.Format != 2 || g.Artifacts.Compatibility.StorageSHA256 != layoutDigest(&g.Disks.Layout) {
		return ErrSuspension
	}
	return nil
}
func generationMatchesLaunch(g SavedGeneration, p LaunchReview) bool {
	if p.MachineID != g.Machine.ID || p.Spec != g.Machine.Spec {
		return false
	}
	if g.Disks == nil {
		return p.StorageLayout == nil && p.Root == g.Checkpoint.Root
	}
	return p.StorageLayout != nil && reflect.DeepEqual(*p.StorageLayout, g.Disks.Layout) && p.Root.MachineID == p.MachineID && rootStorage(p.Root).Volumes[0] == g.Disks.Layout.Storage.Volumes[0] && matchesLaunchStorage(p)
}
