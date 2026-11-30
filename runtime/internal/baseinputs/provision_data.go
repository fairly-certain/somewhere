package baseinputs

import (
	"context"
	"io"
	"os"
	"sync"
)

// DataProvisioner executes pack-specific guest database provisioning.
type DataProvisioner func(ctx context.Context, inputs, directory, approved, expectedBoot string, input io.Reader, output io.Writer, workLease *os.File) error

var (
	dataProvisionerMu sync.RWMutex
	dataProvisioner   DataProvisioner
)

// RegisterDataProvisioner registers a workload pack's guest database provisioner.
// Passing nil restores the default fail-closed refusal.
func RegisterDataProvisioner(fn DataProvisioner) {
	dataProvisionerMu.Lock()
	dataProvisioner = fn
	dataProvisionerMu.Unlock()
}

// ProvisionData delegates guest database provisioning to the registered workload
// pack provider, failing closed with ErrDataPackUnavailable when none is registered.
func ProvisionData(ctx context.Context, inputs, directory, approved, expectedBoot string, input io.Reader, output io.Writer) error {
	return provisionData(ctx, inputs, directory, approved, expectedBoot, input, output, nil)
}

func provisionData(ctx context.Context, inputs, directory, approved, expectedBoot string, input io.Reader, output io.Writer, workLease *os.File) error {
	dataProvisionerMu.RLock()
	fn := dataProvisioner
	dataProvisionerMu.RUnlock()
	if fn == nil {
		return ErrDataPackUnavailable
	}
	return fn(ctx, inputs, directory, approved, expectedBoot, input, output, workLease)
}
