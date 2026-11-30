package backend

import (
	"context"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/guestinfo"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

type (
	MachineResources = guestinfo.MachineResources
	RuntimeResources = guestinfo.RuntimeResources
	CloneSource      = guestinfo.CloneSource
	StorageResources = guestinfo.StorageResources
)

type RuntimeResourceReporter interface {
	RuntimeResources(context.Context, runner.Runner) (RuntimeResources, error)
}

type StorageResourceReporter interface {
	StorageResources(context.Context, runner.Runner) (StorageResources, error)
}
