package gateway

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/clierror"
	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// Ensure returns a working route, starting the gateway when the direct route
// is unavailable. It is what machine creation calls before provisioning.
func (s Service) Ensure(ctx context.Context) (Status, error) {
	return s.EnsureFor(ctx, s.defaultRequirements())
}

// EnsureFor returns a route that reaches the services needed by one operation.
func (s Service) EnsureFor(ctx context.Context, requirements Requirements) (Status, error) {
	status := s.StatusFor(ctx, requirements)
	if status.Mode != ModeDown {
		_ = s.saveState(status)
		return status, nil
	}
	return s.startFrom(ctx, requirements, status)
}

// Start opens the SSH gateway unless the direct route already works. An
// existing SOCKS listener on the bridge (for example another tool's gateway)
// is reused; only the missing forwards are opened under Somewhere's own socket.
func (s Service) Start(ctx context.Context) (Status, error) {
	return s.StartFor(ctx, s.defaultRequirements())
}

// StartFor prepares the owned master for the services an active workflow needs.
// It retains direct preference and the existing external-listener ownership rules.
func (s Service) StartFor(ctx context.Context, requirements Requirements) (Status, error) {
	return s.startFrom(ctx, requirements, s.StatusFor(ctx, requirements))
}

// startFrom opens whatever the probed status shows is missing. Callers pass
// the probe they already made, so a down network is not probed twice before
// the gateway starts.
func (s Service) startFrom(ctx context.Context, requirements Requirements, status Status) (Status, error) {
	if status.Mode == ModeDirect {
		_ = s.saveState(status)
		return status, nil
	}
	if s.Config.MacSSHTarget == "" {
		return status, clierror.New("SW_GATEWAY_TARGET_REQUIRED", "no gateway SSH target is configured").WithHint("Set gateway.mac_ssh_target in config.toml to the ssh alias of the gateway host")
	}
	if !status.Running {
		if err := os.MkdirAll(s.Config.StateDir, 0o700); err != nil {
			return status, clierror.New("SW_GATEWAY_START_FAILED", "cannot create the gateway state directory").WithCause(err)
		}
		_ = os.Remove(s.socket())
		args := []string{"-M", "-S", s.socket(), "-fNT", "-o", "ExitOnForwardFailure=yes", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=3"}
		if !status.SocksExternal {
			args = append(args, "-D", s.socksAddress())
		}
		if addr := s.databaseForwardAddress(); addr != "" && s.Config.DatabaseHost != "" {
			args = append(args, "-L", fmt.Sprintf("%s:%s:%d", addr, s.Config.DatabaseHost, s.Config.DatabasePort))
		}
		args = append(args, s.Config.MacSSHTarget)
		if result, err := s.Runner.Run(ctx, runner.Command{Name: "ssh", Args: args}); err != nil {
			return status, clierror.New("SW_GATEWAY_DOWN", fmt.Sprintf("cannot open the SSH gateway through %s: %s", s.Config.MacSSHTarget, strings.TrimSpace(string(result.Stderr)))).
				WithHint("Check that ssh " + s.Config.MacSSHTarget + " works without a prompt and that the VPN is connected").WithCause(err)
		}
	}
	status = s.StatusFor(ctx, requirements)
	if status.Mode != ModeForward {
		return status, clierror.New("SW_GATEWAY_DOWN", fmt.Sprintf("the gateway is up but the gateway host cannot reach the private network (database=%t registry=%t git=%t)", status.Forward.Database, status.Forward.Registry, status.Forward.Git)).
			WithHint("Connect the VPN on the gateway host, then run sw gateway status")
	}
	_ = s.saveState(status)
	return status, nil
}

// Stop closes Somewhere's SSH master. An external SOCKS listener is left alone.
func (s Service) Stop(ctx context.Context) (Status, error) {
	status := Status{Socket: s.socket(), Target: s.Config.MacSSHTarget}
	if s.masterRunning(ctx) {
		if _, err := s.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", s.socket(), "-O", "exit", s.Config.MacSSHTarget}}); err != nil {
			return status, clierror.New("SW_GATEWAY_STOP_FAILED", "cannot stop the SSH gateway").WithCause(err)
		}
	}
	_ = os.Remove(s.socket())
	_ = os.Remove(s.stateFile())
	status.Mode = ModeDown
	return status, nil
}
