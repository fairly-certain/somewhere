package build

import (
	"fmt"
	"path/filepath"
)

// Policy describes the build limits and lock files on this machine. Consumers
// must lock every slot to exclude builds; this read-only description is no lease.
type Policy struct {
	SchemaVersion int      `json:"schema_version" yaml:"schema_version"`
	MachineMiB    int      `json:"machine_mib" yaml:"machine_mib"`
	CeilingMiB    int      `json:"ceiling_mib" yaml:"ceiling_mib"`
	SlotFiles     []string `json:"slot_files" yaml:"slot_files"`
}

// PolicyFor uses the same capacity policy and paths as the build runner.
func PolicyFor(stateDir string, settings Settings) Policy {
	return Policy{
		SchemaVersion: 1,
		MachineMiB:    settings.MachineMiB,
		CeilingMiB:    settings.CeilingMiB,
		SlotFiles:     slotFiles(stateDir, SlotsFor(settings.MachineMiB)),
	}
}

func slotFiles(stateDir string, slots int) []string {
	paths := make([]string, max(slots, 1))
	for index := range paths {
		paths[index] = filepath.Join(stateDir, "builds", fmt.Sprintf("slot-%d.lock", index))
	}
	return paths
}
