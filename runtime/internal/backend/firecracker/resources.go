package firecracker

import (
	"context"
	"errors"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
	"github.com/fairly-certain/somewhere/runtime/internal/machined"
)

func machineResources(o machined.MachineObservation, at time.Time) *backend.MachineResources {
	r := &backend.MachineResources{ObservedAt: at, ConfiguredCPUs: o.Machine.Spec.CPUs, ConfiguredMemoryBytes: uint64(o.Machine.Spec.MemoryMiB) << 20, LimitBytes: o.MemoryLimitBytes, MeasuredMemoryBytes: o.MemoryCurrentBytes, ReservationBytes: o.JournalReservationBytes, SnapshotReservationBytes: o.SnapshotReservationBytes, Reason: o.Reason, ErrorCode: o.ErrorCode}
	if o.Suspension != nil {
		r.SavedStateBytes, r.SavedStatePhysicalBytes = o.Suspension.SavedBytes, o.Suspension.SavedPhysicalBytes
	}
	return r
}

func (b Backend) RuntimeResources(ctx context.Context, r runner.Runner) (backend.RuntimeResources, error) {
	var observed machined.MachineObservations
	if err := b.read(ctx, r, "observations", &observed); err != nil {
		return backend.RuntimeResources{}, err
	}
	t := observed.Totals
	result := backend.RuntimeResources{ObservedAt: observed.CompletedAt, ConfiguredCPUs: t.ConfiguredCPUs, ConfiguredMemoryBytes: t.ConfiguredMemoryBytes, MeasuredMemoryBytes: t.MeasuredMemoryBytes, UnknownMemoryCount: t.UnknownMemoryCount, ReservationBytes: t.JournalReservationBytes, SavedStateBytes: t.SavedStateBytes, SavedStatePhysicalBytes: t.SavedStatePhysicalBytes, UnknownSavedStateCount: t.UnknownSavedStateCount}
	for _, m := range observed.Machines {
		if m.Retirement == nil {
			result.MachineCount++
		}
	}
	return result, nil
}

func (b Backend) StorageResources(ctx context.Context, r runner.Runner) (backend.StorageResources, error) {
	var status machined.StorageStatus
	if err := b.read(ctx, r, "storage", &status, "status"); err != nil {
		return backend.StorageResources{}, err
	}
	if !status.PoolOnline() || status.Observation.SizeBytes == 0 || status.Observation.AllocatedBytes > status.Observation.SizeBytes {
		return backend.StorageResources{}, errors.New("owned Firecracker storage has no consistent healthy pool observation")
	}
	return backend.StorageResources{TotalBytes: status.Observation.SizeBytes, UsedBytes: status.Observation.AllocatedBytes}, nil
}
