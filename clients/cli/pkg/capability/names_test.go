package capability_test

import (
	"regexp"
	"slices"
	"testing"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/capability"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/kernel"
)

// The Go kernel package sits below this one in the import graph, so its own capability
// constants are literals. Each that forged's registry also has must equal the generated
// constant, so a rename in the registry fails here.
func TestTheKernelNamesAreTheGeneratedOnes(t *testing.T) {
	t.Parallel()
	for kernelName, generated := range map[string]string{
		kernel.CapabilityCancel:       capability.KernelOperationCancelV1,
		kernel.CapabilityAnswer:       capability.KernelOperationAnswerV1,
		kernel.CapabilityUndo:         capability.KernelOperationUndoV1,
		kernel.CapabilityAbandon:      capability.KernelOperationAbandonV1,
		kernel.CapabilityGiveWay:      capability.KernelOperationGiveWayV1,
		kernel.CapabilityTrigger:      capability.KernelOperationTriggerV1,
		kernel.CapabilityResolve:      capability.KernelResourceResolveV1,
		kernel.CapabilityApprovalSave: capability.KernelApprovalSaveV1,
		kernel.CapabilityGrant:        capability.KernelDelegationGrantV1,
		kernel.CapabilityNote:         capability.KernelOperationNoteV1,
		kernel.CapabilitySteer:        capability.KernelOperationSteerV1,
		kernel.CapabilityQueue:        capability.KernelOperationQueueV1,
	} {
		if kernelName != generated {
			t.Errorf("the kernel names %s where the registry names %s", kernelName, generated)
		}
	}
}

// Every generated name is a capability name, once, in order.
func TestTheGeneratedNamesAreSortedCapabilityNames(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+\.v[0-9]+$`)
	if len(capability.All) == 0 || !slices.IsSorted(capability.All) || len(slices.Compact(slices.Clone(capability.All))) != len(capability.All) {
		t.Fatalf("capability.All is not a sorted set of names: %v", capability.All)
	}
	for _, name := range capability.All {
		if !pattern.MatchString(name) {
			t.Errorf("%q is not a capability name", name)
		}
	}
}
