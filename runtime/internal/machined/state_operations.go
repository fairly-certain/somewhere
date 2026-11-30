package machined

import "context"

// Saved-state owners include native effects and their final journal
// acknowledgements. Waiting for one machine must not block another machine or
// ignore cancellation. Durable journals still own recovery after manager death.
func (r *Registry) beginMachineState(ctx context.Context, machine string) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r.stateMu.Lock()
		wait := r.stateWork[machine]
		if wait == nil {
			owner := make(chan struct{})
			if r.stateWork == nil {
				r.stateWork = map[string]chan struct{}{}
			}
			r.stateWork[machine] = owner
			r.stateMu.Unlock()
			return func() {
				r.stateMu.Lock()
				defer r.stateMu.Unlock()
				delete(r.stateWork, machine)
				close(owner)
			}, nil
		}
		r.stateMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}
