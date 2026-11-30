//go:build !linux

package machined

import "context"

type cleanupContentCache struct{}

func newCleanupContentCache() cleanupContentCache { return cleanupContentCache{} }

func (cleanupContentCache) close() {}

func (*Registry) reviewRestoreCancellationFiles(context.Context, PortableRestoreCancellation) ([]CleanupFileIdentity, error) {
	return nil, ErrRestoreCancellation
}
func (*Registry) removeRestoreCancellationFile(context.Context, PortableRestoreCancellation, CleanupFileIdentity, cleanupContentCache) error {
	return ErrRestoreCancellation
}
func (*Registry) restoreCancellationFilesAbsent(context.Context, PortableRestoreCancellation) error {
	return ErrRestoreCancellation
}
