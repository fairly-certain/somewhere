package gateway

import (
	"context"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/fairly-certain/somewhere/clients/cli/pkg/runner"
)

// ProbeDirect checks whether the host reaches the private network itself.
func (s Service) ProbeDirect(ctx context.Context) Probes {
	var probes Probes
	probeAll(
		func() {
			if s.Config.DatabaseHost != "" && s.Config.DatabasePort > 0 {
				probes.Database = s.Dial(ctx, net.JoinHostPort(s.Config.DatabaseHost, strconv.Itoa(s.Config.DatabasePort))) == nil
			}
		},
		func() { probes.Registry = s.HTTPProbe(ctx, s.Config.RegistryProbeURL, "") == nil },
		func() {
			probes.Git = s.Dial(ctx, net.JoinHostPort(s.Config.GitSSHHost, strconv.Itoa(s.Config.GitSSHPort))) == nil
		},
	)
	return probes
}

// probeAll runs independent probes at once; each writes its own field, so a
// status costs the slowest probe rather than their sum.
func probeAll(probes ...func()) {
	var wait sync.WaitGroup
	for _, probe := range probes {
		wait.Go(probe)
	}
	wait.Wait()
}

// probeForward checks the routes through the gateway addresses on the bridge.
func (s Service) probeForward(ctx context.Context) Probes {
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var probes Probes
	probeAll(
		func() {
			if addr := s.databaseForwardAddress(); addr != "" {
				probes.Database = s.Dial(ctx, addr) == nil
			}
		},
		func() { probes.Registry = s.HTTPProbe(ctx, s.Config.RegistryProbeURL, s.socksURL()) == nil },
		func() {
			if s.Runner != nil {
				_, err := s.Runner.Run(ctx, runner.Command{Name: "nc", Args: []string{"-X", "5", "-x", s.socksAddress(), "-z", "-w", "5", s.Config.GitSSHHost, strconv.Itoa(s.Config.GitSSHPort)}})
				probes.Git = err == nil
			}
		},
	)
	return probes
}

func (s Service) masterRunning(ctx context.Context) bool {
	if s.Runner == nil {
		return false
	}
	if _, err := os.Stat(s.socket()); err != nil {
		return false
	}
	_, err := s.Runner.Run(ctx, runner.Command{Name: "ssh", Args: []string{"-S", s.socket(), "-O", "check", s.Config.MacSSHTarget}})
	return err == nil
}

// StatusFor reports whether either route reaches the services this operation
// needs. Direct wins whenever it works. A host that last recorded forward mode
// probes both routes at once, since its direct probes are expected to fail;
// any other host probes the gateway only after the direct route has failed.
func (s Service) StatusFor(ctx context.Context, requirements Requirements) Status {
	return s.probeStatus(ctx, requirements, true)
}

func (s Service) probeStatus(ctx context.Context, requirements Requirements, resolve bool) Status {
	status := Status{Socket: s.socket(), Target: s.Config.MacSSHTarget, SocksAddress: s.socksAddress(), DatabaseAddress: s.databaseForwardAddress()}
	var forward forwardRoute
	speculate := false
	if state, err := LoadState(s.Config.StateDir); err == nil && state.Mode == ModeForward {
		speculate = true
		probeAll(
			func() { status.Direct = s.ProbeDirect(ctx) },
			func() { forward = s.probeForwardRoute(ctx, resolve) },
		)
	} else {
		status.Direct = s.ProbeDirect(ctx)
	}
	if requirements.satisfiedBy(status.Direct) {
		status.Mode = ModeDirect
		status.SocksAddress, status.DatabaseAddress = "", ""
		return status
	}
	if !speculate {
		forward = s.probeForwardRoute(ctx, resolve)
	}
	status.Running, status.SocksExternal, status.Forward = forward.running, forward.external, forward.probes
	if requirements.satisfiedBy(status.Forward) {
		status.Mode = ModeForward
		status.RegistryAddress = forward.registry
	} else {
		status.Mode = ModeDown
	}
	return status
}

// forwardRoute is what the gateway route reports when probed.
type forwardRoute struct {
	running, external bool
	probes            Probes
	registry          string
}

func (s Service) probeForwardRoute(ctx context.Context, resolve bool) forwardRoute {
	var route forwardRoute
	route.running = s.masterRunning(ctx)
	route.external = !route.running && s.Dial(ctx, s.socksAddress()) == nil
	if route.running || route.external {
		// The registry lookup asks the gateway host over SSH and only matters in forward
		// mode, which is likely once the route is up, so it overlaps the probes.
		probeAll(
			func() { route.probes = s.probeForward(ctx) },
			func() {
				if resolve {
					route.registry = s.resolveThroughMac(ctx, registryHost(s.Config.RegistryProbeURL))
				}
			},
		)
	}
	return route
}
