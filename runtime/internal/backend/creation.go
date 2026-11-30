package backend

import (
	"context"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// CreationRequest includes the listing already used by the machine domain.
// Existing definitions may still have an unfinished provider creation journal.
// Limits apply to new machines; recovery must retain the original request.
type CreationRequest struct {
	Name      string
	Source    string
	Existing  *Instance
	CPUs      int
	MemoryMiB int
}

type CreationReceipt struct {
	Recovered bool
	MemoryMiB int
}

// Creator owns populated creation, resource admission and interrupted creation
// recovery before the domain starts or provisions the destination. The source
// is a user-visible alias; the provider freezes its actual immutable identity.
type Creator interface {
	DefaultSource() string
	EnsureCreated(context.Context, runner.Runner, CreationRequest) (CreationReceipt, error)
}
