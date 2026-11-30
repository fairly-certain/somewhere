//go:build !linux

package machined

// Registry retains shared metadata without Linux artifact-import state.
type Registry struct {
	registryState
}
