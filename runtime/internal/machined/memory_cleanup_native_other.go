//go:build !linux

package machined

import "context"

type unsupportedMemoryCleanup struct{}

func newMemoryCleanupHost(string) memoryCleanupHost { return unsupportedMemoryCleanup{} }
func (unsupportedMemoryCleanup) Review(context.Context, memoryResources) ([]MemoryCleanupSet, error) {
	return nil, ErrMachineDestruction
}
func (unsupportedMemoryCleanup) Remove(context.Context, memoryResources, []MemoryCleanupSet) error {
	return ErrMachineDestruction
}
