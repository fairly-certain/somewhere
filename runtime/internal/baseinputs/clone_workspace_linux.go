//go:build linux

package baseinputs

import (
	"context"
	"errors"
	"os"

	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
	"github.com/fairly-certain/somewhere/runtime/internal/strictfile"
	"golang.org/x/sys/unix"
)

type cloneWorkspace struct {
	state, metadata  *os.Root
	envelope         baseverify.Envelope
	plan             SealingPlan
	operation, lease *os.File
}

func (w *cloneWorkspace) close() {
	for _, f := range []*os.File{w.lease, w.operation} {
		if f != nil {
			_ = f.Close()
		}
	}
	for _, r := range []*os.Root{w.metadata, w.state} {
		if r != nil {
			_ = r.Close()
		}
	}
}
func openCloneWorkspace(ctx context.Context, id string) (*cloneWorkspace, error) {
	w := &cloneWorkspace{}
	var err error
	w.state, w.envelope, w.plan, err = loadCloneInspection(id)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*cloneWorkspace, error) { w.close(); return nil, err }
	w.operation, err = lock(ctx, w.state, "inspection.lock")
	if err != nil {
		return fail(err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fail(err)
	}
	w.metadata, err = sealingWorkspace("/home/" + w.envelope.Binding.Current.GuestUser)
	if err != nil {
		return fail(err)
	}
	w.lease, err = strictfile.Open(w.metadata, "build.lock", os.O_RDWR, 0)
	if err != nil {
		return fail(err)
	}
	if err := unix.Flock(int(w.lease.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(err)
	}
	if err := checkSealingLease(w.metadata, w.lease); err != nil {
		return fail(err)
	}
	if err := checkCloneStorage(ctx, w.envelope.Binding.Storage, w.lease); err != nil {
		return fail(err)
	}
	if err := checkCloneIdentity(ctx, w.envelope.Binding, w.lease); err != nil {
		return fail(err)
	}
	if err := noGuestLoginProcesses(); err != nil {
		return fail(err)
	}
	return w, nil
}
func syncCloneReceipt(state *os.Root, name string) error {
	file, err := strictfile.Open(state, name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	return errors.Join(file.Sync(), file.Close(), syncRoot(state))
}
