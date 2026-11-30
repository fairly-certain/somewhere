package machined

import "slices"

func validateMachineDiskGenerations(machine Machine, root *RootDisk, data []DataVolume, generations []DiskGeneration) error {
	for i, p := range generations {
		if validateDiskGeneration(p) != nil || p.Machine != machine || root == nil || p.Layout.Storage.Volumes[0] != rootStorage(*root).Volumes[0] || i > 0 && generations[i-1].ID >= p.ID {
			return ErrMachineDestruction
		}
		for _, v := range p.Layout.Storage.Volumes[1:] {
			if !slices.ContainsFunc(data, func(d DataVolume) bool {
				return d.ID == v.ID && d.MachineID == machine.ID && d.Key == v.Key && d.StoreID == v.StoreID && d.GUID == v.GUID && d.CapacityBytes == v.Bytes
			}) {
				return ErrMachineDestruction
			}
		}
	}
	return nil
}
func (p StorageCleanupPlan) generationCheckpoint(id string) bool {
	for _, g := range p.DiskGenerations {
		if slices.ContainsFunc(g.Snapshots, func(s VolumeCheckpoint) bool { return s.ID == id }) {
			return true
		}
	}
	return false
}
