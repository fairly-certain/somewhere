// Package onboarding checks native Linux setup without mutating it or bypassing login groups.
package onboarding

import (
	"context"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
	"github.com/fairly-certain/somewhere/runtime/internal/backend"
)

type Step = backend.SetupStep
type Plan = backend.SetupPlan
type Settings struct {
	Prerequisites func(context.Context) (bool, string)
	Backend       string
	Runtime       FirecrackerSettings
	SSHConfig     func() (path, block string, err error)
	// GatewayMode, when set, reports the effective route in process; nil runs
	// forge gateway status. Either way the route is probed live.
	GatewayMode func(context.Context) (string, error)
}

func Check(ctx context.Context, r runner.Runner, settings Settings) (Plan, error) {
	if settings.Backend == "" {
		settings.Backend = backend.Firecracker
	}
	if settings.Backend != backend.Firecracker {
		return Plan{}, backend.Unsupported(settings.Backend)
	}
	return checkFirecracker(ctx, r, settings)
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
