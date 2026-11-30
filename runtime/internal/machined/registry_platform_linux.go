package machined

import "sync"

// Registry has one process owner. Native imports share its storage lock.
type Registry struct {
	registryState
	artifactMu sync.Mutex
}
