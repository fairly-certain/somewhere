//go:build !linux

package baseinputs

import (
	"context"
	"github.com/fairly-certain/somewhere/runtime/internal/baseverify"
)

func RunCloneInspection(context.Context, string) (baseverify.Receipt, error) {
	return baseverify.Receipt{}, baseverify.ErrInspection
}
func InspectCloneTools(context.Context, string, int) (string, error) {
	return "", baseverify.ErrInspection
}

func RunCloneRepositoryProbe(context.Context, string) (baseverify.RepositoryProbeReceipt, error) {
	return baseverify.RepositoryProbeReceipt{}, baseverify.ErrInspection
}
func ProbeCloneRepositories(context.Context, string, int) (string, error) {
	return "", baseverify.ErrInspection
}

func RunCloneProbe(context.Context, string) (baseverify.ProbeReceipt, error) {
	return baseverify.ProbeReceipt{}, baseverify.ErrInspection
}
