package build

import "testing"

func TestMachineMemoryAndEnforcementProbes(t *testing.T) {
	_ = CanEnforce()
	if got := MachineMemoryMiB(); got < 0 {
		t.Fatalf("MachineMemoryMiB() = %d, want >= 0", got)
	}
}
