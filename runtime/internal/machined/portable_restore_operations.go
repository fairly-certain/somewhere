package machined

import "context"

type portableRestoreKey struct {
	actor   uint32
	request string
}
type portableRestoreOperation struct {
	done       chan struct{}
	cancel     context.CancelFunc
	cancelling bool
}

// A cancellation interrupts its own active restore, then waits for the owner
// to retain its last acknowledgement. Other restores retain independent locks.
func (r *Registry) beginPortableRestoreOperation(ctx context.Context, key portableRestoreKey, cancelling bool, cancel context.CancelFunc) (func(), error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r.portableRestoreMu.Lock()
		current := r.portableRestoreWork[key]
		if current == nil {
			work := &portableRestoreOperation{done: make(chan struct{}), cancel: cancel, cancelling: cancelling}
			if r.portableRestoreWork == nil {
				r.portableRestoreWork = map[portableRestoreKey]*portableRestoreOperation{}
			}
			r.portableRestoreWork[key] = work
			r.portableRestoreMu.Unlock()
			return func() {
				r.portableRestoreMu.Lock()
				defer r.portableRestoreMu.Unlock()
				delete(r.portableRestoreWork, key)
				close(work.done)
			}, nil
		}
		if cancelling && !current.cancelling {
			current.cancel()
		}
		wait := current.done
		r.portableRestoreMu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait:
		}
	}
}
