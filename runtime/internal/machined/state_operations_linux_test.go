package machined

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type blockingSnapshotHost struct {
	*snapshotHostDouble
	target           string
	entered, release chan struct{}
	targetCalls      atomic.Int32
}

func (h *blockingSnapshotHost) Capture(ctx context.Context, a LaunchAttempt, c MemoryCapture, others []LaunchAttempt) (SnapshotArtifacts, error) {
	if a.MachineID == h.target {
		h.targetCalls.Add(1)
		h.entered <- struct{}{}
		select {
		case <-ctx.Done():
			return SnapshotArtifacts{}, ctx.Err()
		case <-h.release:
		}
	}
	return h.snapshotHostDouble.Capture(ctx, a, c, others)
}

func TestStateOwnershipSeparatesMachinesAndCancelsWaitingRequests(t *testing.T) {
	t.Parallel()
	r, machine, physical, _, _, _, _ := networkedCanaryRegistry(t)
	defer func() { _ = r.Close() }()
	if _, err := r.StartMachine(t.Context(), machine.ID, strings.Repeat("a", 32), 123); err != nil {
		t.Fatal(err)
	}
	other, err := r.DefineMachine(t.Context(), coldDefinition(machine, "other-state-owner", strings.Repeat("b", 32)), 123)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.StartMachine(t.Context(), other.Machine.ID, strings.Repeat("c", 32), 123); err != nil {
		t.Fatal(err)
	}
	host := &blockingSnapshotHost{snapshotHostDouble: &snapshotHostDouble{physical: physical}, target: machine.ID, entered: make(chan struct{}, 4), release: make(chan struct{})}
	r.snapshots = host
	type result struct {
		item MachineSuspension
		err  error
	}
	capture := make(chan result, 1)
	released, joined := false, false
	defer func() {
		if !released {
			close(host.release)
		}
		if !joined {
			<-capture
		}
	}()
	request := strings.Repeat("d", 32)
	go func() {
		item, err := r.SuspendMachine(t.Context(), machine.ID, request, 123)
		capture <- result{item, err}
	}()
	select {
	case <-host.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("capture did not enter native owner")
	}
	// Exercise different public entry points against the same active owner.
	operations, err := r.Suspensions(t.Context())
	if err != nil || len(operations) != 1 {
		t.Fatal("active capture has no durable intent", operations, err)
	}
	for name, run := range map[string]func(context.Context) error{
		"capture retry": func(ctx context.Context) error {
			_, err := r.SuspendMachine(ctx, machine.ID, request, 123)
			return err
		},
		"restore": func(ctx context.Context) error {
			_, err := r.ResumeMachine(ctx, machine.ID, strings.Repeat("e", 32), 123)
			return err
		},
		"abandon": func(ctx context.Context) error {
			_, err := r.AbandonSuspension(ctx, operations[0].ID, 123)
			return err
		},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		waiting := make(chan error, 1)
		go func() { waiting <- run(ctx) }()
		var err error
		select {
		case err = <-waiting:
		case <-time.After(2 * time.Second):
			cancel()
			t.Fatalf("%s ignored cancellation while waiting for ownership", name)
		}
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("%s did not cancel while waiting for native ownership: %v", name, err)
		}
	}
	if host.targetCalls.Load() != 1 {
		t.Fatal("waiting request crossed the active native owner")
	}
	after, err := r.Suspensions(t.Context())
	if err != nil || !reflect.DeepEqual(after, operations) {
		t.Fatal("canceled waiting request changed active recovery intent", after, err)
	}
	// The first machine remains blocked while another captures and pairs its disk.
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if _, err := r.SuspendMachine(ctx, other.Machine.ID, strings.Repeat("f", 32), 123); err != nil {
		t.Fatal("another machine inherited a host-wide state lock", err)
	}
	waiting, stopWaiting := context.WithTimeout(t.Context(), 100*time.Millisecond)
	if _, err := r.ReserveMachineDestruction(waiting, machine.ID, strings.Repeat("8", 32), 123); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("destruction did not honour cancellation before ownership transfer", err)
	}
	stopWaiting()
	close(host.release)
	released = true
	completed := <-capture
	joined = true
	if completed.err != nil || completed.item.Stage != "ready" {
		t.Fatal("waiting request disturbed original capture", completed.item, completed.err)
	}
	replay, err := r.SuspendMachine(t.Context(), machine.ID, request, 123)
	if err != nil || !reflect.DeepEqual(replay, completed.item) || host.targetCalls.Load() != 1 {
		t.Fatal("released owner did not preserve immutable replay", replay, err)
	}
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	if len(r.stateWork) != 0 {
		t.Fatal("completed owners retained in-process leases")
	}
}
