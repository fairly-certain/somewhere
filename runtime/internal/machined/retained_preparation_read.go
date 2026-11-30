package machined

import "context"

type retainedPreparationKey struct{}

// Clone and campaign graphs reach the same sealed preparation and captured
// complete generation through their source, boots, probes and releases. Check
// each immutable source once per graph read. This scope never escapes to the
// caller or survives the next request. Pending and native state is never cached.
type retainedPreparationRead struct {
	registry    *Registry
	items       map[string]BuilderSealPreparation
	generations map[string]DiskGeneration
}

func (r *Registry) retainedPreparationContext(ctx context.Context) context.Context {
	if read, _ := ctx.Value(retainedPreparationKey{}).(*retainedPreparationRead); read != nil && read.registry == r {
		return ctx
	}
	return context.WithValue(ctx, retainedPreparationKey{}, &retainedPreparationRead{registry: r, items: map[string]BuilderSealPreparation{}, generations: map[string]DiskGeneration{}})
}
